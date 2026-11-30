"""Generate and validate a CycloneDX AI-BOM from statically acquired metadata."""
from __future__ import annotations

import hashlib
import json
import shutil
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from config import Config
from modules.dependency_analysis.dependency_scanner import discover_dependencies
from modules.security.findings import sanitize_secrets
from utils.validators import sanitize_filename

_MODEL_EXTENSIONS = {".safetensors", ".onnx", ".gguf", ".ggml", ".pt", ".pth", ".bin", ".model", ".pkl", ".pickle", ".joblib", ".ckpt", ".h5", ".keras"}
_FRAMEWORKS = {"torch", "pytorch", "tensorflow", "keras", "transformers", "onnx", "onnxruntime", "jax", "diffusers", "scikit-learn"}


def is_syft_available() -> bool:
    """Report optional Syft availability for compatibility with existing UI/tool status."""
    configured = Config.SYFT_BINARY
    if configured and Path(configured).is_file():
        return True
    return shutil.which(configured or "syft") is not None


def _component_ref(ecosystem: str, name: str, version: str | None) -> str:
    kind = "pypi" if ecosystem.lower() in {"pypi", "python"} else "npm"
    ref = f"pkg:{kind}/{name.lower().replace('_', '-') }"
    return f"{ref}@{version}" if version and version != "unpinned" else ref


def validate_cyclonedx_bom(bom: dict[str, Any]) -> tuple[bool, list[str]]:
    """Validate required CycloneDX envelope fields and all dependency references."""
    errors: list[str] = []
    if bom.get("bomFormat") != "CycloneDX":
        errors.append("bomFormat must be CycloneDX")
    if str(bom.get("specVersion")) not in {"1.4", "1.5", "1.6"}:
        errors.append("unsupported or missing CycloneDX specVersion")
    if not isinstance(bom.get("serialNumber"), str) or not bom["serialNumber"].startswith("urn:uuid:"):
        errors.append("serialNumber must be a UUID URN")
    if not isinstance(bom.get("version"), int) or bom["version"] < 1:
        errors.append("version must be a positive integer")
    components = bom.get("components")
    if not isinstance(components, list):
        errors.append("components must be an array")
        components = []
    refs = {str(c.get("bom-ref")) for c in components if isinstance(c, dict) and c.get("bom-ref")}
    metadata_component = (bom.get("metadata") or {}).get("component") or {}
    if metadata_component.get("bom-ref"):
        refs.add(str(metadata_component["bom-ref"]))
    seen: set[str] = set()
    for component in components:
        if not isinstance(component, dict) or not component.get("name") or not component.get("type"):
            errors.append("each component requires a name and type")
            continue
        ref = component.get("bom-ref")
        if not ref:
            errors.append(f"component {component.get('name')} has no bom-ref")
        elif ref in seen:
            errors.append(f"duplicate bom-ref: {ref}")
        seen.add(str(ref))
    for dependency in bom.get("dependencies") or []:
        if not isinstance(dependency, dict) or dependency.get("ref") not in refs:
            errors.append("dependency references an unknown component")
            continue
        for child in dependency.get("dependsOn") or []:
            if child not in refs:
                errors.append(f"dependency target is unknown: {child}")
    return not errors, errors


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def generate_sbom(
    repo_dir: Path,
    assessment_id: str,
    *,
    metadata: dict[str, Any] | None = None,
    dependency_result: dict[str, Any] | None = None,
    integrity_result: dict[str, Any] | None = None,
    assessment_timestamp: str | None = None,
) -> dict[str, Any]:
    """Create a CycloneDX 1.5 AI-BOM; repository files are only read and hashed."""
    root = Path(repo_dir)
    if not root.is_dir():
        return {
            "module_name": "sbom", "status": "NOT SCANNED", "severity": "MEDIUM",
            "summary": "AI-BOM was not generated because the acquired repository snapshot is unavailable.",
            "findings": [], "raw_details": {"sbom_generated": False, "completeness": "unavailable"},
            "tool_name": "ModelTrust CycloneDX AI-BOM Generator", "tool_available": True,
        }

    metadata = metadata or {}
    discovered = dependency_result or discover_dependencies(root)
    deps = ((discovered.get("raw_details") or {}).get("dependencies")
            if isinstance(discovered, dict) and "raw_details" in discovered else discovered.get("dependencies")) or []
    integrity = (integrity_result or {}).get("raw_details") or {}
    hashes = {entry.get("file"): entry.get("sha256") for entry in integrity.get("file_entries", []) if entry.get("file") and entry.get("sha256")}
    components: list[dict[str, Any]] = []
    refs: set[str] = set()
    dependency_refs: list[str] = []
    incomplete_reasons: list[str] = []
    if not deps:
        incomplete_reasons.append("No supported dependency manifest or lockfile yielded components.")

    for dep in deps:
        name = str(dep.get("name") or "").strip()
        if not name:
            continue
        ecosystem = str(dep.get("ecosystem") or "PyPI")
        version = str(dep.get("version") or "").strip() or None
        ref = _component_ref(ecosystem, name, version)
        if ref in refs:
            continue
        refs.add(ref)
        dependency_refs.append(ref)
        component: dict[str, Any] = {
            "type": "library", "name": name, "bom-ref": ref,
            "purl": ref,
            "properties": [
                {"name": "modeltrust:ecosystem", "value": ecosystem},
                {"name": "modeltrust:source-manifest", "value": str(dep.get("source_manifest") or "unknown")},
            ],
        }
        if version:
            component["version"] = version
        else:
            component["properties"].append({"name": "modeltrust:version-status", "value": "unavailable or unpinned"})
            incomplete_reasons.append(f"Version unavailable for dependency {name}.")
        if name.lower() in _FRAMEWORKS:
            component["properties"].append({"name": "modeltrust:ai-framework", "value": "true"})
        component["properties"].append({"name": "modeltrust:content-hash", "value": "unavailable: package bytes were not acquired"})
        components.append(component)

    model_refs: list[str] = []
    local_model_paths: set[str] = set()
    for path in sorted(root.rglob("*")):
        if path.is_symlink() or not path.is_file() or path.suffix.lower() not in _MODEL_EXTENSIONS:
            continue
        rel = str(path.relative_to(root)).replace("\\", "/")
        local_model_paths.add(rel)
        try:
            size = path.stat().st_size
            digest = hashes.get(rel) or _sha256(path)
        except OSError:
            incomplete_reasons.append(f"Model artifact metadata unavailable for {rel}.")
            continue
        ref = f"urn:modeltrust:artifact:sha256:{digest}"
        if ref in refs:
            continue
        refs.add(ref)
        model_refs.append(ref)
        components.append({
            "type": "machine-learning-model", "name": Path(rel).name, "bom-ref": ref,
            "hashes": [{"alg": "SHA-256", "content": digest}],
            "properties": [
                {"name": "modeltrust:artifact-path", "value": rel},
                {"name": "modeltrust:size-bytes", "value": str(size)},
                {"name": "modeltrust:format", "value": path.suffix.lower().lstrip(".")},
            ],
        })

    for remote in metadata.get("remote_files") or []:
        rel = str(remote.get("path") or "").replace("\\", "/").lstrip("/")
        if not rel or rel in local_model_paths or Path(rel).suffix.lower() not in _MODEL_EXTENSIONS:
            continue
        size = remote.get("size")
        ref = "urn:modeltrust:unacquired-artifact:" + hashlib.sha256(rel.encode("utf-8")).hexdigest()
        if ref in refs:
            continue
        refs.add(ref)
        model_refs.append(ref)
        components.append({
            "type": "machine-learning-model", "name": Path(rel).name, "bom-ref": ref,
            "properties": [
                {"name": "modeltrust:artifact-path", "value": rel},
                {"name": "modeltrust:format", "value": Path(rel).suffix.lower().lstrip(".")},
                {"name": "modeltrust:size-bytes", "value": str(size) if size else "unavailable"},
                {"name": "modeltrust:metadata-source", "value": "hosting platform file listing"},
                {"name": "modeltrust:content-hash", "value": "unavailable: artifact was not acquired locally"},
            ],
        })
        incomplete_reasons.append(f"Model artifact was listed remotely but not acquired: {Path(rel).name}.")

    if not model_refs:
        incomplete_reasons.append("No model artifact was locally available for metadata extraction.")
    if not metadata.get("repository_url"):
        incomplete_reasons.append("Repository URL metadata was unavailable.")
    if not (metadata.get("sha") or metadata.get("commit") or metadata.get("revision") or metadata.get("commits") or metadata.get("default_branch")):
        incomplete_reasons.append("Repository revision metadata was unavailable.")
    unique_reasons = list(dict.fromkeys(incomplete_reasons))
    repo_name = str(metadata.get("full_name") or assessment_id)
    commits = metadata.get("commits") or []
    revision = metadata.get("sha") or metadata.get("commit") or metadata.get("revision")
    if not revision and commits and isinstance(commits[0], dict):
        revision = commits[0].get("sha")
    revision = revision or metadata.get("default_branch")
    root_ref = f"urn:modeltrust:assessment:{sanitize_filename(assessment_id)}"
    bom_timestamp = assessment_timestamp or datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    root_properties = [
        {"name": "modeltrust:assessment-id", "value": assessment_id},
        {"name": "modeltrust:repository-platform", "value": str(metadata.get("platform") or "unknown")},
        {"name": "modeltrust:repository-url", "value": str(metadata.get("repository_url") or "unavailable")},
        {"name": "modeltrust:metadata-source", "value": "hosting platform API metadata; not independent publisher verification"},
        {"name": "modeltrust:provenance-cryptographically-verified", "value": "false"},
        {"name": "modeltrust:ai-bom-completeness", "value": "complete" if not unique_reasons else "partial"},
    ]
    root_properties.extend({"name": "modeltrust:coverage-note", "value": reason} for reason in unique_reasons)
    if revision:
        root_properties.append({"name": "modeltrust:revision", "value": str(revision)})
    if metadata.get("owner"):
        root_properties.append({"name": "modeltrust:publisher-namespace", "value": str(metadata["owner"])})
    bom = {
        "bomFormat": "CycloneDX", "specVersion": "1.5", "serialNumber": f"urn:uuid:{uuid.uuid4()}", "version": 1,
        "metadata": {
            "timestamp": bom_timestamp,
            "tools": {"components": [{"type": "application", "name": "ModelTrust", "version": "1.0"}]},
            "component": {"type": "application", "name": repo_name, "bom-ref": root_ref, "properties": root_properties},
        },
        "components": components,
        "dependencies": [{"ref": root_ref, "dependsOn": sorted(set(dependency_refs + model_refs))}],
    }
    for ref in sorted(set(dependency_refs + model_refs)):
        bom["dependencies"].append({"ref": ref, "dependsOn": []})

    bom = sanitize_secrets(bom)
    valid, validation_errors = validate_cyclonedx_bom(bom)
    if not valid:
        return {
            "module_name": "sbom", "status": "NOT SCANNED", "severity": "MEDIUM",
            "summary": "AI-BOM generation failed CycloneDX structural validation.", "findings": [],
            "raw_details": {"sbom_generated": False, "validation_errors": validation_errors},
            "tool_name": "ModelTrust CycloneDX AI-BOM Generator", "tool_available": True,
        }

    Config.SBOM_DIR.mkdir(parents=True, exist_ok=True)
    safe_id = sanitize_filename(assessment_id)
    filename = f"ai_bom_{safe_id}.cdx.json"
    output_path = Config.SBOM_DIR / filename
    output_path.write_text(json.dumps(bom, indent=2, ensure_ascii=False), encoding="utf-8")
    completeness = "complete" if not unique_reasons else "partial"
    return {
        "module_name": "sbom", "status": "PASS", "severity": "NONE",
        "summary": f"CycloneDX 1.5 AI-BOM generated with {len(components)} component(s); completeness: {completeness}.",
        "findings": [],
        "raw_details": {
            "sbom_generated": True, "sbom_filename": filename, "bom_format": "CycloneDX",
            "spec_version": "1.5", "component_count": len(components), "components": components[:250],
            "relationships": bom["dependencies"], "completeness": completeness,
            "completeness_reasons": unique_reasons, "cyclonedx_valid": True,
            "security_risk": "evaluated separately by security scanners and policy",
        },
        "tool_name": "ModelTrust CycloneDX AI-BOM Generator", "tool_available": True,
    }
