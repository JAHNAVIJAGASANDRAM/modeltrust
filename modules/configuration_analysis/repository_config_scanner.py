"""Statically inspect repository setup/configuration files for risky commands."""
from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any

from modules.security.findings import normalize_findings, sanitize_secrets


_SKIP_DIRS = {".git", ".venv", "venv", "node_modules", "__pycache__", ".modeltrust"}
_MAX_FILE_BYTES = 1_000_000
_MAX_TOTAL_BYTES = 20_000_000
_CONFIG_NAMES = {"dockerfile", "makefile", "setup.py", "pyproject.toml", "package.json", "pipfile", "gemfile", "procfile"}
_CONFIG_SUFFIXES = {".sh", ".bash", ".zsh", ".ps1", ".bat", ".cmd", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".conf", ".json", ".py", ".js", ".ts"}
_RULES: tuple[tuple[str, str, str, re.Pattern[str]], ...] = (
    ("Remote content piped to an interpreter", "HIGH", "Download scripts to a file, verify a pinned checksum/signature, then inspect before running.", re.compile(r"(?i)(?:curl|wget|iwr|irm|invoke-webrequest)\b[^\n|]*\|\s*(?:(?:ba)?sh|iex)\b")),
    ("Dynamic evaluation in setup or install code", "HIGH", "Replace dynamic evaluation with reviewed, explicit commands and avoid evaluating repository-controlled strings.", re.compile(r"(?i)(?:\beval\s*\(|\bexec\s*\(|\bos\.system\s*\()")),
    ("Subprocess launched with shell=True", "HIGH", "Use an argument list with shell=False and validate every executable and argument.", re.compile(r"(?is)(?:subprocess\.(?:run|popen|call|check_call|check_output)|Popen)\s*\([\s\S]{0,500}?shell\s*=\s*True")),
    ("TLS verification disabled", "MEDIUM", "Keep certificate verification enabled and configure a trusted CA instead of disabling TLS checks.", re.compile(r"(?i)(?:verify\s*=\s*False|sslverify\s*=\s*false|strict-ssl\s+false|--trusted-host\b|--insecure\b|curl\s+-k\b)")),
    ("World-writable permissions configured", "HIGH", "Use least-privilege file permissions and avoid recursive world-writable access.", re.compile(r"(?i)(?:chmod\s+(?:-R\s+)?777|mode\s*=\s*0o777)")),
    ("Privileged command in install configuration", "MEDIUM", "Avoid privileged install steps; build with least privilege in a disposable environment.", re.compile(r"(?i)(?:^|[;&|])\s*sudo\s+")),
    ("Remote dependency source in install configuration", "MEDIUM", "Pin dependencies to reviewed releases or immutable commits from trusted registries.", re.compile(r"(?i)(?:pip\s+install\s+[^\n]*(?:git\+(?:https?|ssh)://|https?://)|npm\s+install\s+https?://)")),
)


def _is_config_file(path: Path) -> bool:
    name = path.name.lower()
    return name in _CONFIG_NAMES or path.suffix.lower() in _CONFIG_SUFFIXES or ".github/workflows/" in path.as_posix().lower()


def scan_repository_configuration(repo_dir: Path) -> dict[str, Any]:
    """Read selected setup and config files as text; never invoke their commands."""
    root = Path(repo_dir).resolve()
    if not root.is_dir():
        return {
            "module_name": "configuration_analysis", "status": "NOT SCANNED", "severity": "LOW",
            "summary": "Configuration scan was not run because the repository directory is unavailable.",
            "findings": normalize_findings("configuration_analysis", [{
                "title": "Repository configuration unavailable for scan", "severity": "LOW",
                "evidence": "No readable repository directory was provided.",
                "remediation": "Acquire a repository snapshot and re-run the scan.",
            }]),
            "raw_details": {"scanned_files": 0, "skipped_large_files": 0},
            "tool_name": "ModelTrust Repository Configuration Scanner", "tool_available": True,
        }
    findings: list[dict[str, Any]] = []
    scanned_files = total_bytes = skipped_large_files = 0
    for directory, dirs, files in os.walk(root, followlinks=False):
        dirs[:] = sorted(name for name in dirs if name not in _SKIP_DIRS and not (Path(directory) / name).is_symlink())
        for name in sorted(files):
            path = Path(directory) / name
            if path.is_symlink() or not _is_config_file(path):
                continue
            try:
                size = path.stat().st_size
                if size > _MAX_FILE_BYTES or total_bytes + size > _MAX_TOTAL_BYTES:
                    skipped_large_files += 1
                    continue
                raw = path.read_bytes()
            except OSError:
                continue
            if b"\x00" in raw:
                continue
            total_bytes += len(raw)
            scanned_files += 1
            text = raw.decode("utf-8", errors="replace")
            relative = str(path.relative_to(root)).replace("\\", "/")
            lines = text.splitlines()
            for title, severity, remediation, pattern in _RULES:
                for match in pattern.finditer(text):
                    line_no = text.count("\n", 0, match.start()) + 1
                    line_text = lines[line_no - 1].strip() if line_no <= len(lines) else title
                    findings.append({
                        "title": title,
                        "category": "Repository Configuration",
                        "severity": severity,
                        "file": relative,
                        "line": line_no,
                        "evidence": sanitize_secrets(line_text)[:300],
                        "description": "A risky installation or configuration pattern was found by static inspection.",
                        "remediation": remediation,
                    })
    if skipped_large_files:
        findings.append({
            "title": "Configuration scan coverage is partial",
            "category": "Scanner Coverage",
            "severity": "LOW",
            "evidence": f"{skipped_large_files} configuration file(s) skipped by size.",
            "description": "Some repository configuration content was not inspected because of scanner limits.",
            "remediation": "Review excluded files in a trusted environment before approving the repository.",
        })
    severity_codes = [str(item["severity"]).upper() for item in findings]
    highest = next((level for level in ("CRITICAL", "HIGH", "MEDIUM", "LOW") if level in severity_codes), "NONE")
    return {
        "module_name": "configuration_analysis",
        "status": "WARNING" if findings or skipped_large_files else "PASS",
        "severity": highest,
        "summary": f"Repository configuration scan inspected {scanned_files} file(s), found {len(findings)} risky pattern(s).",
        "findings": normalize_findings("configuration_analysis", findings),
        "raw_details": {"scanned_files": scanned_files, "skipped_large_files": skipped_large_files, "finding_count": len(findings)},
        "tool_name": "ModelTrust Repository Configuration Scanner",
        "tool_available": True,
    }
