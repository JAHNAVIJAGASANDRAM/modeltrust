"""
Module 6: Integrity Verification using SHA-256 cryptographic hashing.

Computes per-file SHA-256 hashes and a deterministic composite repository digest,
and supports re-verifying stored artifacts to detect modification or tampering.
"""
from __future__ import annotations

import hashlib
import os
import re
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any

from utils.logger import get_logger

logger = get_logger("modeltrust.integrity")


def _safe_relative_name(value: Any) -> bool:
    text = str(value or "")
    posix = PurePosixPath(text.replace("\\", "/"))
    windows = PureWindowsPath(text)
    return bool(text) and not posix.is_absolute() and not windows.is_absolute() and not windows.drive and ".." not in posix.parts


def compute_file_sha256(file_path: Path) -> str:
    """Compute SHA-256 hex digest of a file using streaming 64KB chunks."""
    hasher = hashlib.sha256()
    with open(file_path, "rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            hasher.update(chunk)
    return hasher.hexdigest()


def compute_directory_hashes(repo_dir: Path) -> dict[str, Any]:
    """
    Compute SHA-256 hashes for all files in repo_dir and a deterministic
    composite SHA-256 digest over sorted '<rel_path>:<sha256>' lines.
    """
    repo_dir = Path(repo_dir)
    if not repo_dir.exists() or not repo_dir.is_dir():
        raise FileNotFoundError(f"Repository directory does not exist: {repo_dir}")

    file_hashes: dict[str, str] = {}
    file_entries: list[dict[str, Any]] = []
    inaccessible_files: list[dict[str, str]] = []
    inaccessible_directories: list[dict[str, str]] = []
    skipped_symlinks = 0
    total_bytes = 0

    def on_walk_error(error: OSError) -> None:
        name = getattr(error, "filename", None)
        try:
            rel = str(Path(name).relative_to(repo_dir)).replace("\\", "/") if name else "."
        except (ValueError, TypeError):
            rel = "unknown"
        inaccessible_directories.append({"directory": rel, "reason": type(error).__name__})

    for directory, dirnames, filenames in os.walk(repo_dir, topdown=True, followlinks=False, onerror=on_walk_error):
        safe_dirs = []
        for name in sorted(dirnames):
            child_dir = Path(directory) / name
            try:
                if child_dir.is_symlink():
                    skipped_symlinks += 1
                    continue
            except OSError as exc:
                inaccessible_directories.append({
                    "directory": str(child_dir.relative_to(repo_dir)).replace("\\", "/"),
                    "reason": type(exc).__name__,
                })
                continue
            safe_dirs.append(name)
        dirnames[:] = safe_dirs
        for name in sorted(filenames):
            path = Path(directory) / name
            try:
                if path.is_symlink():
                    skipped_symlinks += 1
                    continue
                if not path.is_file():
                    continue
                rel = str(path.relative_to(repo_dir)).replace("\\", "/")
                if not _safe_relative_name(rel):
                    inaccessible_files.append({"file": "[unsafe relative path]", "reason": "UnsafePath"})
                    continue
                size = path.stat().st_size
                digest = compute_file_sha256(path)
            except OSError as exc:
                try:
                    rel = str(path.relative_to(repo_dir)).replace("\\", "/")
                    if not _safe_relative_name(rel):
                        rel = "[unsafe relative path]"
                except ValueError:
                    rel = "unknown"
                inaccessible_files.append({"file": rel, "reason": type(exc).__name__})
                continue
            total_bytes += size
            file_hashes[rel] = digest
            file_entries.append({"file": rel, "sha256": digest, "size_bytes": size})

    manifest_hasher = hashlib.sha256()
    for rel in sorted(file_hashes.keys()):
        manifest_hasher.update(f"{rel}:{file_hashes[rel]}\n".encode("utf-8"))
    composite_hash = manifest_hasher.hexdigest()

    return {
        "composite_hash": composite_hash,
        "file_count": len(file_entries),
        "total_size_bytes": total_bytes,
        "file_hashes": file_hashes,
        "file_entries": file_entries,
        "inaccessible_files": inaccessible_files,
        "inaccessible_directories": inaccessible_directories,
        "skipped_symlink_count": skipped_symlinks,
        "partial": bool(inaccessible_files or inaccessible_directories or skipped_symlinks),
    }


def generate_integrity_report(
    repo_dir: Path,
    expected_composite_hash: str | None = None,
    expected_file_hashes: dict[str, str] | None = None,
    partial_download: bool = False,
) -> dict[str, Any]:
    """
    Generate SHA-256 integrity hashes for repository artifacts.
    If expected hashes are supplied, compare them with a complete snapshot. Differences
    are reported as repository changes; partial snapshots remain inconclusive.
    """
    try:
        current = compute_directory_hashes(repo_dir)
    except Exception as exc:
        logger.error("Integrity hashing failed (%s).", type(exc).__name__)
        return {
            "module_name": "integrity",
            "status": "WARNING",
            "severity": "LOW",
            "summary": "Integrity result is inconclusive because the repository snapshot could not be read.",
            "findings": [
                {
                    "title": "Artifact Integrity Snapshot Unavailable",
                    "severity": "LOW",
                    "description": "The snapshot could not be read completely; no integrity verification is claimed.",
                    "recommendation": "Re-acquire repository files and verify storage accessibility.",
                }
            ],
            "raw_details": {"error_type": type(exc).__name__, "partial": True, "verification_status": "INCONCLUSIVE"},
            "tool_name": "SHA-256 Cryptographic Hasher",
            "tool_available": True,
        }

    # Do not claim a complete result when acquisition skipped files, even if
    # that left no regular file to hash.
    if current.get("partial") or partial_download:
        return {
            "module_name": "integrity",
            "status": "WARNING",
            "severity": "LOW",
            "summary": (f"Partial artifact integrity manifest: hashed {current['file_count']} file(s); "
                        f"{len(current['inaccessible_files'])} inaccessible and "
                        f"{len(current['inaccessible_directories'])} inaccessible directory(ies); "
                        f"{current['skipped_symlink_count']} symlink(s) skipped; "
                        f"acquisition partial={bool(partial_download)}. Comparison is inconclusive."),
            "findings": [{
                "title": "Artifact Integrity Coverage Is Partial", "severity": "LOW",
                "description": "One or more files could not be safely hashed; this is not a clean verification.",
                "recommendation": "Re-acquire the snapshot with readable regular files before comparing integrity.",
            }],
            "raw_details": {**current, "partial_download": bool(partial_download), "comparison": "inconclusive due to partial acquisition or unreadable files", "verification_status": "INCONCLUSIVE"},
            "tool_name": "SHA-256 Cryptographic Hasher", "tool_available": True,
        }

    if current["file_count"] == 0:
        return {
            "module_name": "integrity",
            "status": "WARNING",
            "severity": "LOW",
            "summary": "No local files were hashed (empty repository snapshot).",
            "findings": [
                {
                    "title": "Empty Repository Snapshot",
                    "severity": "LOW",
                    "description": "Zero files were downloaded locally for SHA-256 hashing.",
                    "recommendation": "Verify repository download limits or remote repository contents.",
                }
            ],
            "raw_details": current,
            "tool_name": "SHA-256 Cryptographic Hasher",
            "tool_available": True,
        }

    # Optional comparison against previously recorded hashes
    if expected_composite_hash or expected_file_hashes:
        verification = compare_hashes(
            current=current,
            expected_composite_hash=expected_composite_hash,
            expected_file_hashes=expected_file_hashes,
        )
        if not verification["verified"]:
            findings = []
            if verification["modified_files"]:
                findings.append({
                    "title": f"Changed Files Detected ({len(verification['modified_files'])})",
                    "severity": "MEDIUM",
                    "description": "SHA-256 content differs from the previous assessment for: " + ", ".join(verification["modified_files"][:10]),
                    "recommendation": "Review the changed files and assess whether the repository update was expected.",
                })
            if verification["missing_files"]:
                findings.append({
                    "title": f"Missing Artifact Files ({len(verification['missing_files'])})",
                    "severity": "MEDIUM",
                    "description": "Previously recorded files are missing: " + ", ".join(verification["missing_files"][:10]),
                    "recommendation": "Review whether repository files were intentionally removed.",
                })
            if verification["added_files"]:
                findings.append({
                    "title": f"Unexpected Added Files ({len(verification['added_files'])})",
                    "severity": "INFORMATIONAL",
                    "description": "Unexpected new files present: " + ", ".join(verification["added_files"][:10]),
                    "recommendation": "Review newly added files as part of the repository update.",
                })
            if not findings:
                findings.append({
                    "title": "Artifact Snapshot Changed",
                    "severity": "INFORMATIONAL",
                    "description": (
                        "The snapshot's composite hash differs from the previous assessment."
                    ),
                    "recommendation": "Review the repository change and confirm it matches the intended revision.",
                })

            return {
                "module_name": "integrity",
                "status": "WARNING",
                "severity": "MEDIUM",
                "summary": (
                    f"Artifact comparison: changed {len(verification['modified_files'])}, "
                    f"removed {len(verification['missing_files'])}, "
                    f"added {len(verification['added_files'])}, "
                    f"unchanged {len(verification['unchanged_files'])} file(s)."
                ),
                "findings": findings,
                "raw_details": {
                    **current,
                    "verification": verification,
                    "comparison": "compared with the latest complete prior assessment; changes do not alone prove tampering",
                },
                "tool_name": "SHA-256 Cryptographic Hasher",
                "tool_available": True,
            }

    return {
        "module_name": "integrity",
        "status": "PASS",
        "severity": "NONE",
        "summary": (
            f"SHA-256 integrity manifest generated for {current['file_count']} file(s). "
            f"Composite SHA-256: {current['composite_hash']}"
        ),
        "findings": [],
        "raw_details": {
            "composite_hash": current["composite_hash"],
            "file_count": current["file_count"],
            "total_size_bytes": current["total_size_bytes"],
            "file_hashes": current["file_hashes"],
            "file_entries": current["file_entries"],
            "verified": False,
            "comparison": "not available; no earlier assessment supplied",
            "partial_download": bool(partial_download),
        },
        "tool_name": "SHA-256 Cryptographic Hasher",
        "tool_available": True,
    }


def compare_hashes(
    current: dict[str, Any],
    expected_composite_hash: str | None = None,
    expected_file_hashes: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Compare current directory hashes against recorded baseline hashes."""
    modified: list[str] = []
    missing: list[str] = []
    added: list[str] = []
    unchanged: list[str] = []

    curr_map = current.get("file_hashes") or {}
    if expected_file_hashes is not None:
        if (not isinstance(expected_file_hashes, dict)
                or any(not _safe_relative_name(rel) for rel in expected_file_hashes)
                or any(not re.fullmatch(r"[0-9a-fA-F]{64}", str(digest)) for digest in expected_file_hashes.values())):
            return {
                "verified": False, "inconclusive": True, "composite_match": False,
                "expected_composite_hash": expected_composite_hash,
                "current_composite_hash": current.get("composite_hash"),
                "modified_files": [], "missing_files": [], "added_files": [], "unchanged_files": [],
            }
        for rel, exp_hash in expected_file_hashes.items():
            if rel not in curr_map:
                missing.append(rel)
            elif curr_map[rel] != exp_hash:
                modified.append(rel)
            else:
                unchanged.append(rel)
        for rel in curr_map:
            if rel not in expected_file_hashes:
                added.append(rel)

    composite_match = (
        True
        if expected_composite_hash is None
        else (current.get("composite_hash") == expected_composite_hash)
    )
    if expected_composite_hash is not None and not re.fullmatch(r"[0-9a-fA-F]{64}", str(expected_composite_hash)):
        return {
            "verified": False, "inconclusive": True, "composite_match": False,
            "expected_composite_hash": expected_composite_hash,
            "current_composite_hash": current.get("composite_hash"),
            "modified_files": [], "missing_files": [], "added_files": [], "unchanged_files": [],
        }
    verified = composite_match and not modified and not missing and not added
    if current.get("partial"):
        verified = False

    return {
        "verified": verified,
        "inconclusive": bool(current.get("partial")),
        "composite_match": composite_match,
        "expected_composite_hash": expected_composite_hash,
        "current_composite_hash": current.get("composite_hash"),
        "modified_files": modified,
        "missing_files": missing,
        "added_files": added,
        "unchanged_files": unchanged,
    }


def verify_artifact_integrity(
    repo_dir: Path | str,
    expected_composite_hash: str,
    expected_file_hashes: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Re-compute hashes on stored repository directory and verify against recorded baseline."""
    path = Path(repo_dir)
    if not path.exists():
        return {
            "verified": False,
            "inconclusive": True,
            "status": "INCONCLUSIVE",
            "reason": "Stored artifact directory is unavailable; no integrity conclusion is possible.",
            "modified_files": [],
            "missing_files": [],
            "added_files": [],
            "unchanged_files": [],
            "expected_composite_hash": expected_composite_hash,
            "current_composite_hash": None,
        }

    try:
        current = compute_directory_hashes(path)
    except OSError as exc:
        return {
            "verified": False, "inconclusive": True, "status": "INCONCLUSIVE",
            "reason": f"Stored artifact directory could not be read ({type(exc).__name__}); no integrity conclusion is possible.",
            "modified_files": [], "missing_files": [], "added_files": [], "unchanged_files": [],
            "expected_composite_hash": expected_composite_hash, "current_composite_hash": None,
        }
    if current.get("partial") or current.get("file_count", 0) == 0:
        return {
            "verified": False, "inconclusive": True, "status": "INCONCLUSIVE",
            "reason": (f"Snapshot is incomplete: {len(current.get('inaccessible_files') or [])} inaccessible file(s), "
                       f"{len(current.get('inaccessible_directories') or [])} inaccessible directory(ies), "
                       f"{current.get('skipped_symlink_count', 0)} symlink(s) skipped; no integrity conclusion is possible."),
            "modified_files": [], "missing_files": [], "added_files": [], "unchanged_files": [],
            "expected_composite_hash": expected_composite_hash,
            "current_composite_hash": current.get("composite_hash"),
        }
    result = compare_hashes(current, expected_composite_hash, expected_file_hashes)
    if result.get("inconclusive"):
        result["status"] = "INCONCLUSIVE"
        result["reason"] = "Stored comparison manifest contains an unsafe relative path; no integrity conclusion is possible."
        return result
    if result["verified"]:
        result["status"] = "VERIFIED"
        result["reason"] = "All SHA-256 artifact hashes match the certified baseline."
    else:
        result["status"] = "TAMPERED"
        result["reason"] = (
            f"Integrity verification FAILED! Modified: {len(result['modified_files'])}, "
            f"Missing: {len(result['missing_files'])}, Added: {len(result['added_files'])}."
        )
    return result
