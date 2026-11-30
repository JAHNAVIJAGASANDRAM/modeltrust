"""Normalize and redact scanner findings before they reach persisted reports."""
from __future__ import annotations

import re
from typing import Any


_SECRET_PATTERNS = (
    re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"),
    re.compile(r"\b(?:glpat-[A-Za-z0-9_-]{20,}|hf_[A-Za-z0-9]{20,})\b"),
    re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"),
    re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{30,}\b"),
    re.compile(r"\b\d{8,}:[A-Za-z0-9_-]{25,}\b"),
    re.compile(r"(?i)\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis)://[^/@\s:]+:[^/@\s]{6,}@[^/\s]+"),
    re.compile(r"(?i)\bBasic\s+[A-Za-z0-9+/]{20,}={0,2}"),
    re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/-]{20,}={0,2}"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
    re.compile(r"(?is)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----"),
    re.compile(
        r"(?i)\b(api[_-]?key|secret|token|password|passwd|access[_-]?key|client[_-]?secret)"
        r"(\s*[:=]\s*)(['\"]?)([^\s'\",;]{8,})"
    ),
)


def sanitize_secrets(value: Any) -> Any:
    """Recursively replace recognizable secret values while preserving surrounding context."""
    if isinstance(value, str):
        result = value
        for pattern in _SECRET_PATTERNS:
            if pattern.groups >= 4:
                result = pattern.sub(lambda match: f"{match.group(1)}{match.group(2)}{match.group(3)}<redacted>", result)
            else:
                result = pattern.sub("<redacted>", result)
        return result
    if isinstance(value, dict):
        return {key: sanitize_secrets(item) for key, item in value.items()}
    if isinstance(value, list):
        return [sanitize_secrets(item) for item in value]
    if isinstance(value, tuple):
        return tuple(sanitize_secrets(item) for item in value)
    return value


_SEVERITY_LABELS = {
    "CRITICAL": "Critical", "HIGH": "High", "MEDIUM": "Medium",
    "MODERATE": "Medium", "LOW": "Low", "INFO": "Informational",
    "INFORMATIONAL": "Informational", "UNKNOWN": "Informational", "NONE": "Informational",
}


def normalize_findings(scanner: str, findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Ensure every finding has stable category, severity, location, evidence, and remediation fields."""
    normalized: list[dict[str, Any]] = []
    for original in findings:
        finding = sanitize_secrets(dict(original))
        severity_code = str(finding.get("severity_code") or finding.get("severity") or "INFORMATIONAL").upper()
        severity = _SEVERITY_LABELS.get(severity_code, "Informational")
        evidence = finding.get("evidence") or finding.get("code_snippet") or finding.get("description") or "Static scanner finding."
        remediation = finding.get("remediation") or finding.get("recommendation") or "Review the finding and apply a safe, supported fix."
        finding.update({
            "scanner": str(finding.get("scanner") or scanner),
            "category": str(finding.get("category") or scanner),
            "title": str(finding.get("title") or "Security finding"),
            "severity": severity,
            "severity_code": severity_code,
            "evidence": str(evidence)[:500],
            "remediation": str(remediation)[:500],
        })
        if not finding.get("file"):
            finding["file"] = finding.get("manifest") or finding.get("source_file")
        if finding.get("line") is not None:
            try:
                finding["line"] = max(1, int(finding["line"]))
            except (TypeError, ValueError):
                finding.pop("line", None)
        normalized.append(sanitize_secrets(finding))
    return normalized
