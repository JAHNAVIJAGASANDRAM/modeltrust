"""Find likely credentials in text files without retaining matched values."""
from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any

from modules.security.findings import normalize_findings, sanitize_secrets


_SKIP_DIRS = {".git", ".venv", "venv", "node_modules", "__pycache__", ".modeltrust"}
_MAX_FILE_BYTES = 1_000_000
_MAX_TOTAL_BYTES = 30_000_000
_MAX_FILES = 10_000
_PLACEHOLDER = re.compile(r"(?i)(example|sample|dummy|placeholder|changeme|your[_-]?key|redacted|replace[_-]?me|not[_-]?real)")
_RULES: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    ("Private key material", "CRITICAL", re.compile(
        r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----[\s\S]{20,}?-----END (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----"
    )),
    ("AWS access key", "HIGH", re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b")),
    ("GitHub access token", "HIGH", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,})\b")),
    ("GitLab or Hugging Face access token", "HIGH", re.compile(r"\b(?:glpat-[A-Za-z0-9_-]{20,}|hf_[A-Za-z0-9]{20,})\b")),
    ("OpenAI or Stripe API key", "HIGH", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b")),
    ("Slack access token", "HIGH", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("Google API key", "HIGH", re.compile(r"\bAIza[0-9A-Za-z_-]{30,}\b")),
    ("Bot access token", "HIGH", re.compile(r"\b\d{8,}:[A-Za-z0-9_-]{25,}\b")),
    ("Database connection credential", "HIGH", re.compile(r"(?i)\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis)://[^/@\s:]+:[^/@\s]{6,}@[^/\s]+")),
    ("HTTP Basic credential", "HIGH", re.compile(r"(?i)\bBasic\s+[A-Za-z0-9+/]{20,}={0,2}")),
    ("Bearer credential", "HIGH", re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/-]{20,}={0,2}")),
    ("JWT credential", "HIGH", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
    ("Credential assignment", "HIGH", re.compile(
        r"(?i)\b(api[_-]?key|access[_-]?(?:token|key)|auth[_-]?token|client[_-]?secret|secret(?:[_-]?key)?|password|passwd|private[_-]?key)"
        r"\s*[:=]\s*['\"]?([^\s'\",;#]{8,})"
    )),
)


def _candidate_files(root: Path):
    for directory, dirs, files in os.walk(root, followlinks=False):
        dirs[:] = sorted(name for name in dirs if name not in _SKIP_DIRS and not (Path(directory) / name).is_symlink())
        for name in sorted(files):
            path = Path(directory) / name
            if not path.is_symlink() and path.is_file():
                yield path


def scan_secrets(repo_dir: Path) -> dict[str, Any]:
    """Inspect bounded text content and emit redacted evidence only."""
    root = Path(repo_dir).resolve()
    if not root.is_dir():
        return {
            "module_name": "secret_analysis", "status": "NOT SCANNED", "severity": "LOW",
            "summary": "Secret scan was not run because the repository directory is unavailable.",
            "findings": normalize_findings("secret_analysis", [{
                "title": "Repository source unavailable for secret scan", "severity": "LOW",
                "evidence": "No readable repository directory was provided.",
                "remediation": "Acquire a repository snapshot and re-run the scan.",
            }]),
            "raw_details": {"scanned_files": 0, "scan_limited": False},
            "tool_name": "ModelTrust Secret Scanner", "tool_available": True,
        }
    findings: list[dict[str, Any]] = []
    scanned_files = skipped_large_files = total_bytes = 0
    scan_limited = False
    for path in _candidate_files(root):
        if scanned_files + skipped_large_files >= _MAX_FILES:
            scan_limited = True
            break
        try:
            size = path.stat().st_size
            if size > _MAX_FILE_BYTES or total_bytes + size > _MAX_TOTAL_BYTES:
                skipped_large_files += 1
                continue
            raw = path.read_bytes()
        except OSError:
            continue
        total_bytes += len(raw)
        if b"\x00" in raw:
            continue
        text = raw.decode("utf-8", errors="replace")
        scanned_files += 1
        relative = str(path.relative_to(root)).replace("\\", "/")
        seen: set[tuple[int, str]] = set()
        for rule, severity, pattern in _RULES:
            for match in pattern.finditer(text):
                value = match.group(0)
                if _PLACEHOLDER.search(value):
                    continue
                line_no = text.count("\n", 0, match.start()) + 1
                key = (line_no, rule)
                if key in seen:
                    continue
                seen.add(key)
                lines = text.splitlines()
                evidence = sanitize_secrets(lines[line_no - 1].strip()) if line_no <= len(lines) else "Credential-like value detected."
                findings.append({
                    "title": rule,
                    "category": "Exposed Secret",
                    "severity": severity,
                    "file": relative,
                    "line": line_no,
                    "evidence": evidence[:300] or "Credential-like value detected; value redacted.",
                    "description": "A credential-shaped value was found in repository text. The matched value is not retained.",
                    "remediation": "Revoke and rotate the credential, remove it from repository history, and use a managed secret store.",
                })
    if skipped_large_files or scan_limited:
        findings.append({
            "title": "Secret scan coverage is partial",
            "category": "Scanner Coverage",
            "severity": "LOW",
            "evidence": f"{skipped_large_files} file(s) skipped by size and scan limit reached={scan_limited}.",
            "description": "Some repository text was not inspected by the bounded secret scan.",
            "remediation": "Review excluded files in a trusted environment or adjust repository contents before reassessment.",
        })
    findings.sort(key=lambda item: (str(item.get("file") or ""), int(item.get("line") or 0), str(item.get("title") or "")))
    severities = [str(item["severity"]).upper() for item in findings]
    highest = "CRITICAL" if "CRITICAL" in severities else "HIGH" if "HIGH" in severities else "NONE"
    status = "WARNING" if findings else "PASS"
    if scan_limited or skipped_large_files:
        status = "WARNING"
    return {
        "module_name": "secret_analysis",
        "status": status,
        "severity": highest,
        "summary": (
            f"Secret scan inspected {scanned_files} text file(s), found {len(findings)} credential-like value(s); "
            f"{skipped_large_files} large file(s) and scan limit reached={scan_limited}."
        ),
        "findings": normalize_findings("secret_analysis", findings),
        "raw_details": {
            "scanned_files": scanned_files,
            "skipped_large_files": skipped_large_files,
            "scan_limited": scan_limited,
            "finding_count": len(findings),
        },
        "tool_name": "ModelTrust Secret Scanner",
        "tool_available": True,
    }
