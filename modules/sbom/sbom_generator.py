"""Generate and validate a CycloneDX AI-BOM from statically acquired metadata."""
from __future__ import annotations

import hashlib
import json
import shutil
import uuid
from datetime import datetime, timezone
from collections import defaultdict
from pathlib import Path
from typing import Any

from config import Config
from cyclonedx.schema import SchemaVersion
from cyclonedx.validation.json import JsonStrictValidator
from modules.dependency_analysis.dependency_scanner import discover_dependencies
from modules.security.findings import sanitize_secrets
from packageurl import PackageURL
from utils.validators import sanitize_filename

_MODEL_EXTENSIONS = {".safetensors", ".onnx", ".gguf", ".ggml", ".pt", ".pth", ".bin", ".model", ".pkl", ".pickle", ".joblib", ".ckpt", ".h5", ".keras"}
_FRAMEWORKS = {"torch", "pytorch", "tensorflow", "keras", "transformers", "onnx", "onnxruntime", "jax", "diffusers", "scikit-learn"}
_PURL_TYPES = {"pypi": "pypi", "python": "pypi", "conda": "conda", "npm": "npm"}


def _dependency_identity(dependency: dict[str, Any]) -> tuple[str, str, str | None]:
    ecosystem = str(dependency.get("ecosystem") or "PyPI").strip().lower()
    name = str(dependency.get("name") or "").strip()
    if ecosystem in {"pypi", "python", "conda"}:
        name = name.lower().replace("_", "-").replace(".", "-")
    else:
        name = name.lower()
    version = str(dependency.get("version") or "").strip() or None
    return ecosystem, name, version


def is_syft_available() -> bool:
    """Report optional Syft availability for compatibility with existing UI/tool status."""
    configured = Config.SYFT_BINARY
    if configured and Path(configured).is_file():
        return True
    return shutil.which(configured or "syft") is not None


def _component_ref(ecosystem: str, name: str, version: str | None) -> str | None:
    """Create a canonical purl only for ecosystems ModelTrust actually supports."""
    purl_type = _PURL_TYPES.get(ecosystem.strip().lower())
    if not purl_type or not name.strip():
        return None
    try:
        return PackageURL(type=purl_type, name=name.strip(), version=version or None).to_string()
    except (TypeError, ValueError):
        return None


def validate_cyclonedx_bom(bom: dict[str, Any]) -> tuple[bool, list[str]]:
    """Validate against the official CycloneDX 1.5 JSON Schema plus relationship references."""
    errors: list[str] = []
    if bom.get("bomFormat") != "CycloneDX":
        errors.append("bomFormat must be CycloneDX")
    if str(bom.get("specVersion")) != "1.5":
        errors.append("specVersion must be CycloneDX 1.5")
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
    if errors:
        return False, errors
    try:
        validation_errors = JsonStrictValidator(SchemaVersion.V1_5).validate_str(json.dumps(bom), all_errors=True)
    except Exception as exc:
        return False, [f"official CycloneDX schema validation unavailable: {type(exc).__name__}"]
    if validation_errors:
        errors.extend(str(error) for error in validation_errors)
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
    source_discovery = discover_dependencies(root)
    dependency_details = (dependency_result or {}).get("raw_details") or {}
    discovered_deps = source_discovery.get("dependencies") or []
    reported_deps = dependency_details.get("dependencies") or []
    deps_by_identity = {_dependency_identity(dep): dep for dep in discovered_deps if isinstance(dep, dict) and dep.get("name")}
    deps_by_identity.update({_dependency_identity(dep): dep for dep in reported_deps if isinstance(dep, dict) and dep.get("name")})
    deps = list(deps_by_identity.values())
    integrity = (integrity_result or {}).get("raw_details") or {}
    hashes = {entry.get("file"): entry.get("sha256") for entry in integrity.get("file_entries", []) if entry.get("file") and entry.get("sha256")}
    components: list[dict[str, Any]] = []
    refs: set[str] = set()
    dependency_refs: list[str] = []
    dependency_ref_by_identity: dict[tuple[str, str, str | None], str] = {}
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
        if ref is None:
            ref = "urn:modeltrust:unsupported-package:" + hashlib.sha256(
                f"{ecosystem}\0{name}\0{version or ''}".encode("utf-8")
            ).hexdigest()
            component_purl = None
            incomplete_reasons.append(f"No Package URL could be generated for ecosystem/component {ecosystem}:{name}.")
        else:
            component_purl = ref
        if ref in refs:
            continue
        refs.add(ref)
        dependency_refs.append(ref)
        dependency_ref_by_identity[_dependency_identity(dep)] = ref
        component: dict[str, Any] = {
            "type": "library", "name": name, "bom-ref": ref,
            "properties": [
                {"name": "modeltrust:ecosystem", "value": ecosystem},
                {"name": "modeltrust:source-manifest", "value": str(dep.get("source_manifest") or "unknown")},
            ],
        }
        if component_purl:
            component["purl"] = component_purl
        else:
            component["properties"].append({"name": "modeltrust:purl-status", "value": "unsupported ecosystem; no purl generated"})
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
        {"name": "modeltrust:dependency-relationships-status", "value": "unavailable"},
    ]
    root_properties.extend({"name": "modeltrust:coverage-note", "value": reason} for reason in unique_reasons)
    if revision:
        root_properties.append({"name": "modeltrust:revision", "value": str(revision)})
    if metadata.get("owner"):
        root_properties.append({"name": "modeltrust:publisher-namespace", "value": str(metadata["owner"])})

    relationship_records = dependency_details.get("relationships") or source_discovery.get("relationships") or []
    source_relationship_status = (dependency_details.get("relationship_status")
                                  or source_discovery.get("relationship_status") or "unavailable")
    if deps and not relationship_records:
        incomplete_reasons.append("Dependency relationships were unavailable from supported source metadata.")
    graph: dict[str, set[str]] = defaultdict(set)
    unmapped_relationship_count = 0

    def lookup_dependency_ref(descriptor: dict[str, Any] | None) -> str | None:
        if not isinstance(descriptor, dict):
            return None
        identity = _dependency_identity(descriptor)
        exact = dependency_ref_by_identity.get(identity)
        if exact or identity[2] is not None:
            return exact
        possible = {
            ref for (ecosystem, name, _version), ref in dependency_ref_by_identity.items()
            if ecosystem == identity[0] and name == identity[1]
        }
        return next(iter(possible)) if len(possible) == 1 else None

    for relation in relationship_records:
        if relation.get("mapping_status") == "unresolved_or_ambiguous":
            unmapped_relationship_count += 1
            continue
        target = relation.get("to")
        if not isinstance(target, dict):
            unmapped_relationship_count += 1
            continue
        target_ref = lookup_dependency_ref(target)
        parent = relation.get("from")
        parent_ref = root_ref if parent is None else lookup_dependency_ref(parent)
        if target_ref is None or parent_ref is None:
            unmapped_relationship_count += 1
            continue
        graph[parent_ref].add(target_ref)
    relationship_status = "unavailable"
    if relationship_records and unmapped_relationship_count == 0:
        relationship_status = "declared_in_source_not_independently_verified"
    elif relationship_records:
        relationship_status = "partially_mapped"
        incomplete_reasons.append("Some declared dependency relationships could not be mapped unambiguously.")
    elif source_relationship_status != "unavailable":
        relationship_status = str(source_relationship_status)
    for prop in root_properties:
        if prop.get("name") == "modeltrust:dependency-relationships-status":
            prop["value"] = relationship_status
        if prop.get("name") == "modeltrust:ai-bom-completeness":
            prop["value"] = "partial" if incomplete_reasons else "complete"
    prior_coverage_notes = {prop["value"] for prop in root_properties if prop.get("name") == "modeltrust:coverage-note"}
    for reason in incomplete_reasons:
        if reason not in prior_coverage_notes:
            root_properties.append({"name": "modeltrust:coverage-note", "value": reason})
            prior_coverage_notes.add(reason)
    unique_reasons = list(dict.fromkeys(incomplete_reasons))
    bom_dependencies = [
        {"ref": parent_ref, "dependsOn": sorted(children)}
        for parent_ref, children in sorted(graph.items())
    ]
    declared_relationships = [
        {**relation, "relationship": relation.get("relationship", "dependsOn"),
         "inferred": False, "independently_verified": False}
        for relation in relationship_records
    ]
    bom = {
        "bomFormat": "CycloneDX", "specVersion": "1.5", "serialNumber": f"urn:uuid:{uuid.uuid4()}", "version": 1,
        "metadata": {
            "timestamp": bom_timestamp,
            "tools": {"components": [{"type": "application", "name": "ModelTrust", "version": "1.0"}]},
            "component": {"type": "application", "name": repo_name, "bom-ref": root_ref, "properties": root_properties},
        },
        "components": components,
        "dependencies": bom_dependencies,
    }

    bom = sanitize_secrets(bom)
    valid, validation_errors = validate_cyclonedx_bom(bom)
    if not valid:
        return {
            "module_name": "sbom", "status": "NOT SCANNED", "severity": "MEDIUM",
            "summary": "AI-BOM generation failed official CycloneDX 1.5 JSON Schema validation.", "findings": [],
            "raw_details": {"sbom_generated": False, "validation_errors": validation_errors,
                            "validation_mode": "official CycloneDX 1.5 JSON Schema"},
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
            "relationships": declared_relationships,
            "relationship_status": relationship_status,
            "relationship_counts": {"declared": len(declared_relationships), "inferred": 0, "independently_verified": 0},
            "completeness": completeness,
            "completeness_reasons": unique_reasons, "cyclonedx_valid": True,
            "validation_mode": "official CycloneDX 1.5 JSON Schema",
            "security_risk": "evaluated separately by security scanners and policy",
        },
        "tool_name": "ModelTrust CycloneDX AI-BOM Generator", "tool_available": True,
    }
