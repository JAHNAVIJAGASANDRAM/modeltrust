"""
Static dependency manifest parser for Python and JavaScript repositories.

Parses requirements.txt, pyproject.toml, setup.py (AST only, NEVER executed),
Pipfile, environment.yml, and package.json.
"""
from __future__ import annotations

import ast
import json
import re
import tomllib
from pathlib import Path
from typing import Any

import yaml

from utils.logger import get_logger

logger = get_logger("modeltrust.dependency.scanner")

_REQ_LINE_RE = re.compile(
    r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]+\])?\s*([=<>!~]=?[^;#\s,]+(?:\s*,\s*[=<>!~]=?[^;#\s,]+)*)?"
)
_EXACT_VER_RE = re.compile(r"^==\s*([A-Za-z0-9][A-Za-z0-9._+-]*)$")


def _normalize_pkg_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name.strip().lower())


def _parse_pep508_spec(raw: str) -> dict[str, Any] | None:
    """Extract package name, raw specifier, and exact pinned version (if ==) from a PEP 508 string."""
    cleaned = raw.split(";", 1)[0].split("#", 1)[0].strip()
    if not cleaned or cleaned.startswith(("-", "git+", "http://", "https://", ".")):
        return None

    m = _REQ_LINE_RE.match(cleaned)
    if not m:
        return None

    name = m.group(1).strip()
    spec = (m.group(2) or "").strip()
    exact_match = _EXACT_VER_RE.search(spec)
    exact_version = exact_match.group(1) if exact_match else None

    return {
        "name": name,
        "normalized_name": _normalize_pkg_name(name),
        "specifier": spec or "unpinned",
        "version": exact_version,
        "ecosystem": "PyPI",
    }


def _parse_requirements_txt(path: Path) -> list[dict[str, Any]]:
    deps: list[dict[str, Any]] = []
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return deps

    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or line.startswith("-"):
            continue
        parsed = _parse_pep508_spec(line)
        if parsed:
            deps.append(parsed)
    return deps


def _parse_pyproject_toml(path: Path) -> list[dict[str, Any]]:
    deps: list[dict[str, Any]] = []
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8", errors="replace"))
    except Exception as exc:
        logger.warning("Failed to parse pyproject.toml (%s): %s", path, exc)
        return deps

    project = data.get("project") or {}
    for entry in project.get("dependencies") or []:
        if isinstance(entry, str):
            parsed = _parse_pep508_spec(entry)
            if parsed:
                deps.append(parsed)

    opt_deps = project.get("optional-dependencies") or {}
    if isinstance(opt_deps, dict):
        for group_entries in opt_deps.values():
            if isinstance(group_entries, list):
                for entry in group_entries:
                    if isinstance(entry, str):
                        parsed = _parse_pep508_spec(entry)
                        if parsed:
                            deps.append(parsed)

    # Poetry dependencies
    poetry = (data.get("tool") or {}).get("poetry") or {}
    poetry_deps = poetry.get("dependencies") or {}
    if isinstance(poetry_deps, dict):
        for pkg, constraint in poetry_deps.items():
            if pkg.lower() == "python":
                continue
            spec = constraint if isinstance(constraint, str) else (
                constraint.get("version", "") if isinstance(constraint, dict) else ""
            )
            exact = spec.lstrip("=^~ ") if spec and re.match(r"^==?\s*\d", spec) else None
            deps.append({
                "name": pkg,
                "normalized_name": _normalize_pkg_name(pkg),
                "specifier": spec or "unpinned",
                "version": exact,
                "ecosystem": "PyPI",
            })

    return deps


def _parse_setup_py_static(path: Path) -> list[dict[str, Any]]:
    """Statically parse install_requires from setup.py using Python AST without executing code."""
    deps: list[dict[str, Any]] = []
    try:
        source = path.read_text(encoding="utf-8", errors="replace")
        tree = ast.parse(source, filename=str(path))
    except Exception:
        return deps

    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            for kw in node.keywords:
                if kw.arg == "install_requires" and isinstance(kw.value, (ast.List, ast.Tuple)):
                    for elt in kw.value.elts:
                        if isinstance(elt, ast.Constant) and isinstance(elt.value, str):
                            parsed = _parse_pep508_spec(elt.value)
                            if parsed:
                                deps.append(parsed)
    return deps


def _parse_environment_yml(path: Path) -> list[dict[str, Any]]:
    deps: list[dict[str, Any]] = []
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8", errors="replace"))
    except Exception:
        return deps

    if not isinstance(data, dict):
        return deps

    for item in data.get("dependencies") or []:
        if isinstance(item, str):
            # Conda declarations have a distinct ecosystem and must not be
            # mislabeled as PyPI packages in vulnerability queries or purls.
            conda_spec = re.sub(r"^[A-Za-z0-9._-]+::", "", item.strip())
            match = re.match(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)(?:\s*(?:==|=|>=|<=|>|<)\s*([A-Za-z0-9.*+_-]+))?", conda_spec)
            if match and match.group(1).lower() != "python":
                name, version = match.groups()
                deps.append({
                    "name": name, "normalized_name": _normalize_pkg_name(name),
                    "specifier": f"=={version}" if version else "unpinned",
                    "version": version, "ecosystem": "conda",
                })
        elif isinstance(item, dict) and isinstance(item.get("pip"), list):
            for pip_dep in item["pip"]:
                if isinstance(pip_dep, str):
                    parsed = _parse_pep508_spec(pip_dep)
                    if parsed:
                        deps.append(parsed)
    return deps


def _npm_lock_relationships(path: Path) -> list[dict[str, Any]]:
    """Extract only edges explicitly present in package-lock/npm-shrinkwrap data."""
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except (OSError, json.JSONDecodeError):
        return []
    relationships: list[dict[str, Any]] = []

    def descriptor(name: str, entry: Any) -> dict[str, Any] | None:
        if not isinstance(entry, dict) or not entry.get("version"):
            return None
        return {"ecosystem": "npm", "name": name, "version": str(entry["version"])}

    packages = data.get("packages")
    if isinstance(packages, dict):
        by_name: dict[str, list[dict[str, Any]]] = {}
        package_descriptors: dict[str, dict[str, Any]] = {}
        for package_path, entry in packages.items():
            if not package_path or not isinstance(entry, dict) or "node_modules/" not in package_path:
                continue
            name = package_path.rsplit("node_modules/", 1)[-1]
            item = descriptor(name, entry)
            if item:
                package_descriptors[package_path] = item
                by_name.setdefault(name, []).append(item)

        def add_edges(parent: dict[str, Any] | None, mapping: Any) -> None:
            if not isinstance(mapping, dict):
                return
            for child_name in mapping:
                matches = by_name.get(str(child_name), [])
                child = matches[0] if len(matches) == 1 else {
                    "ecosystem": "npm", "name": str(child_name), "version": None,
                }
                relationships.append({
                    "from": parent, "to": child, "source": path.name,
                    "relationship": "dependsOn", "verification": "declared_in_lockfile",
                    "independently_verified": False,
                    "mapping_status": "resolved" if len(matches) == 1 else "unresolved_or_ambiguous",
                })

        root_entry = packages.get("")
        if isinstance(root_entry, dict):
            add_edges(None, root_entry.get("dependencies"))
            add_edges(None, root_entry.get("devDependencies"))
        for package_path, parent in package_descriptors.items():
            entry = packages.get(package_path) or {}
            add_edges(parent, entry.get("dependencies"))

    # npm lock v1 stores dependency trees recursively, which preserves edges
    # and root declarations without attempting package resolution.
    def visit_v1(mapping: Any, parent: dict[str, Any] | None = None) -> None:
        if not isinstance(mapping, dict):
            return
        for name, entry in mapping.items():
            child = descriptor(str(name), entry)
            if not child:
                continue
            relationships.append({
                "from": parent, "to": child, "source": path.name,
                "relationship": "dependsOn", "verification": "declared_in_lockfile",
                "independently_verified": False,
            })
            visit_v1(entry.get("dependencies"), child)

    if isinstance(data.get("dependencies"), dict):
        visit_v1(data["dependencies"])
    unique: dict[tuple[Any, ...], dict[str, Any]] = {}
    for relation in relationships:
        parent = relation.get("from") or {"ecosystem": "root", "name": "repository", "version": None}
        child = relation["to"]
        key = (parent.get("ecosystem"), parent.get("name"), parent.get("version"), child["name"], child["version"])
        unique[key] = relation
    return list(unique.values())


def _root_dependency_relationships(dependencies: list[dict[str, Any]], source: str) -> list[dict[str, Any]]:
    """Record direct dependencies explicitly declared by a project manifest."""
    return [{
        "from": None,
        "to": {"ecosystem": dep.get("ecosystem", "PyPI"), "name": dep.get("name"), "version": dep.get("version")},
        "source": source,
        "relationship": "dependsOn",
        "verification": "declared_in_manifest",
        "independently_verified": False,
    } for dep in dependencies if dep.get("name")]


def _python_toml_lock_relationships(path: Path) -> list[dict[str, Any]]:
    """Extract package edges explicitly declared by supported Python lockfiles."""
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8", errors="replace"))
    except (OSError, tomllib.TOMLDecodeError):
        return []
    packages = data.get("package") or []
    if not isinstance(packages, list):
        return []
    by_name: dict[str, list[dict[str, Any]]] = {}
    descriptors: list[tuple[dict[str, Any], dict[str, Any]]] = []
    for entry in packages:
        if not isinstance(entry, dict) or not entry.get("name") or not entry.get("version"):
            continue
        name = str(entry["name"])
        descriptor = {"ecosystem": "PyPI", "name": name, "version": str(entry["version"])}
        by_name.setdefault(_normalize_pkg_name(name), []).append(descriptor)
        descriptors.append((entry, descriptor))

    relationships = []
    for entry, parent in descriptors:
        declared = entry.get("dependencies") or {}
        names: list[str] = []
        if isinstance(declared, dict):
            names = [str(name) for name in declared]
        elif isinstance(declared, list):
            for item in declared:
                if isinstance(item, dict) and item.get("name"):
                    names.append(str(item["name"]))
                elif isinstance(item, str):
                    names.append(item.split()[0])
        for name in names:
            candidates = by_name.get(_normalize_pkg_name(name), [])
            relationships.append({
                "from": parent,
                "to": candidates[0] if len(candidates) == 1 else {"ecosystem": "PyPI", "name": name, "version": None},
                "source": path.name,
                "relationship": "dependsOn", "verification": "declared_in_lockfile",
                "independently_verified": False,
                "mapping_status": "resolved" if len(candidates) == 1 else "unresolved_or_ambiguous",
            })
    return relationships


def _parse_package_json(path: Path) -> list[dict[str, Any]]:
    deps: list[dict[str, Any]] = []
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except Exception:
        return deps

    if not isinstance(data, dict):
        return deps

    for section in ("dependencies", "devDependencies"):
        mapping = data.get(section) or {}
        if isinstance(mapping, dict):
            for pkg, ver in mapping.items():
                ver_str = str(ver or "").strip()
                exact_semver = re.fullmatch(
                    r"v?\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?", ver_str
                )
                clean_ver = ver_str.lstrip("v") if exact_semver else None
                deps.append({
                    "name": pkg,
                    "normalized_name": pkg.lower(),
                    "specifier": ver_str or "unpinned",
                    "version": clean_ver,
                    "ecosystem": "npm",
                })
    return deps


def _locked_dependency(name: str, version: Any, manifest: str, ecosystem: str = "PyPI") -> dict[str, Any] | None:
    version_text = str(version or "").strip()
    if version_text.startswith("=="):
        version_text = version_text[2:]
    if not name or not version_text or version_text in ("*", "latest"):
        return None
    normalized = name.lower() if ecosystem == "npm" else _normalize_pkg_name(name)
    return {
        "name": name,
        "normalized_name": normalized,
        "specifier": f"=={version_text}",
        "version": version_text,
        "ecosystem": ecosystem,
        "locked": True,
        "source_manifest": manifest,
    }


def _parse_python_toml_lock(path: Path) -> list[dict[str, Any]]:
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8", errors="replace"))
    except (OSError, tomllib.TOMLDecodeError):
        return []
    packages = data.get("package") or []
    if not isinstance(packages, list):
        return []
    manifest = path.name
    return [item for entry in packages if isinstance(entry, dict)
            if (item := _locked_dependency(str(entry.get("name") or ""), entry.get("version"), manifest))]


def _parse_pipfile_lock(path: Path) -> list[dict[str, Any]]:
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except (OSError, json.JSONDecodeError):
        return []
    deps = []
    for section in ("default", "develop"):
        mapping = data.get(section) or {}
        if not isinstance(mapping, dict):
            continue
        for name, entry in mapping.items():
            version = entry.get("version") if isinstance(entry, dict) else entry
            item = _locked_dependency(name, version, path.name)
            if item:
                deps.append(item)
    return deps


def _parse_npm_lock(path: Path) -> list[dict[str, Any]]:
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except (OSError, json.JSONDecodeError):
        return []
    deps: list[dict[str, Any]] = []
    packages = data.get("packages") or {}
    if isinstance(packages, dict):
        for package_path, entry in packages.items():
            if not package_path or not isinstance(entry, dict):
                continue
            marker = "node_modules/"
            if marker not in package_path:
                continue
            name = package_path.rsplit(marker, 1)[-1]
            item = _locked_dependency(name, entry.get("version"), path.name, "npm")
            if item:
                deps.append(item)
    # npm lock v1 nests transitive entries under dependencies.
    def visit(mapping: Any) -> None:
        if not isinstance(mapping, dict):
            return
        for name, entry in mapping.items():
            if not isinstance(entry, dict):
                continue
            item = _locked_dependency(name, entry.get("version"), path.name, "npm")
            if item:
                deps.append(item)
            visit(entry.get("dependencies"))
    visit(data.get("dependencies"))
    return deps


def _parse_yarn_lock(path: Path) -> list[dict[str, Any]]:
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return []
    deps = []
    selectors: list[str] = []
    for line in lines + [""]:
        if line and not line[0].isspace() and line.rstrip().endswith(":"):
            selectors = [part.strip().strip('"\'') for part in line.rstrip()[:-1].split(",")]
            continue
        match = re.match(r"\s+version\s+['\"]?([^'\"\s]+)", line)
        if match:
            for selector in selectors:
                name_match = re.match(r"^(@[^/]+/[^@]+|[^@]+)@", selector)
                if name_match:
                    item = _locked_dependency(name_match.group(1), match.group(1), path.name, "npm")
                    if item:
                        deps.append(item)
            selectors = []
    return deps


def _parse_pnpm_lock(path: Path) -> list[dict[str, Any]]:
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8", errors="replace"))
    except (OSError, yaml.YAMLError):
        return []
    if not isinstance(data, dict):
        return []
    deps = []
    spec_re = re.compile(r"^(@[^/]+/[^@]+|[^@]+)@([^()]+)(?:\(.*\))?$")
    for section in ("packages", "snapshots"):
        mapping = data.get(section) or {}
        if not isinstance(mapping, dict):
            continue
        for spec, entry in mapping.items():
            match = spec_re.match(str(spec).strip().strip("'\""))
            if not match:
                continue
            name, version = match.groups()
            if version.startswith("npm:"):
                continue
            item = _locked_dependency(name, version, path.name, "npm")
            if item:
                deps.append(item)
    return deps


def discover_dependencies(repo_dir: Path) -> dict[str, Any]:
    """Discover dependency manifests and extract deduplicated dependency descriptors."""
    repo_dir = Path(repo_dir)
    manifests: list[str] = []
    requirements_files: list[Path] = []
    lock_files: list[str] = []
    extracted: list[dict[str, Any]] = []
    relationships: list[dict[str, Any]] = []
    seen_keys: set[tuple[str, str, str]] = set()

    def _add(dep: dict[str, Any], rel_manifest: str) -> None:
        key = (dep["ecosystem"], dep["normalized_name"], dep.get("version") or dep.get("specifier") or "")
        if key in seen_keys:
            return
        seen_keys.add(key)
        dep["source_manifest"] = rel_manifest
        extracted.append(dep)

    for path in sorted(repo_dir.rglob("*")):
        if not path.is_file() or path.is_symlink():
            continue
        # Skip hidden virtualenvs or git folders
        if any(part.startswith(".") or part in ("node_modules", "__pycache__", "venv") for part in path.relative_to(repo_dir).parts):
            continue

        fname = path.name.lower()
        rel = str(path.relative_to(repo_dir)).replace("\\", "/")

        if fname == "requirements.txt" or (fname.startswith("requirements") and fname.endswith((".txt", ".lock"))):
            manifests.append(rel)
            requirements_files.append(path)
            if fname.endswith(".lock"):
                lock_files.append(rel)
            parsed = _parse_requirements_txt(path)
            relationships.extend(_root_dependency_relationships(parsed, rel))
            for dep in parsed:
                _add(dep, rel)
        elif fname == "pyproject.toml":
            manifests.append(rel)
            parsed = _parse_pyproject_toml(path)
            relationships.extend(_root_dependency_relationships(parsed, rel))
            for dep in parsed:
                _add(dep, rel)
        elif fname == "setup.py":
            manifests.append(rel)
            parsed = _parse_setup_py_static(path)
            relationships.extend(_root_dependency_relationships(parsed, rel))
            for dep in parsed:
                _add(dep, rel)
        elif fname in ("environment.yml", "environment.yaml"):
            manifests.append(rel)
            parsed = _parse_environment_yml(path)
            relationships.extend(_root_dependency_relationships(parsed, rel))
            for dep in parsed:
                _add(dep, rel)
        elif fname == "package.json":
            manifests.append(rel)
            parsed = _parse_package_json(path)
            relationships.extend(_root_dependency_relationships(parsed, rel))
            for dep in parsed:
                _add(dep, rel)
        elif fname in {"poetry.lock", "uv.lock", "pdm.lock"}:
            manifests.append(rel)
            lock_files.append(rel)
            for dep in _parse_python_toml_lock(path):
                _add(dep, rel)
            relationships.extend(_python_toml_lock_relationships(path))
        elif fname == "pipfile.lock":
            manifests.append(rel)
            lock_files.append(rel)
            for dep in _parse_pipfile_lock(path):
                _add(dep, rel)
        elif fname in {"package-lock.json", "npm-shrinkwrap.json"}:
            manifests.append(rel)
            lock_files.append(rel)
            for dep in _parse_npm_lock(path):
                _add(dep, rel)
            relationships.extend(_npm_lock_relationships(path))
        elif fname == "yarn.lock":
            manifests.append(rel)
            lock_files.append(rel)
            for dep in _parse_yarn_lock(path):
                _add(dep, rel)
        elif fname == "pnpm-lock.yaml":
            manifests.append(rel)
            lock_files.append(rel)
            for dep in _parse_pnpm_lock(path):
                _add(dep, rel)

    return {
        "manifests": manifests,
        "requirements_files": requirements_files,
        "lock_files": lock_files,
        "dependencies": extracted,
        "relationships": relationships,
        "relationship_status": "declared_in_source" if relationships else "unavailable",
    }
