"""Presentation rules for vulnerability findings in reports and APIs."""
from __future__ import annotations

from typing import Any

from modules.security.findings import sanitize_secrets


def disclose_vulnerability_findings(findings: list[dict[str, Any]], *, detailed: bool) -> list[dict[str, Any]]:
    """Return safe vulnerability summaries, adding sanitized evidence when authorized."""
    output = []
    for raw in findings or []:
        if not isinstance(raw, dict):
            continue
        item = sanitize_secrets(raw)
        if detailed:
            output.append(item)
            continue
        severity = str(item.get("severity") or item.get("severity_code") or "Unknown")
        output.append({
            "title": "Dependency vulnerability identified",
            "severity": severity,
            "severity_code": str(item.get("severity_code") or severity).upper(),
            "summary": "A vulnerable dependency was identified. Detailed evidence is restricted.",
            "description": "A dependency requires review for a known security issue.",
            "remediation": "Upgrade to a vendor supported fixed version; if unavailable, disable the affected component or limit its exposure and monitor for updates.",
            "recommendation": "Upgrade to a vendor supported fixed version; if unavailable, disable the affected component or limit its exposure and monitor for updates.",
            "evidence": "Restricted",
        })
    return output


def apply_assessment_disclosure(bundle: dict[str, Any], *, detailed: bool) -> dict[str, Any]:
    """Copy an assessment bundle and apply identical disclosure to dependency findings."""
    result = dict(bundle)
    scans = dict(result.get("scans") or {})
    dependency = scans.get("dependency_analysis")
    if isinstance(dependency, dict):
        dependency = dict(dependency)
        dependency["findings"] = disclose_vulnerability_findings(
            dependency.get("findings") or [], detailed=detailed
        )
        scans["dependency_analysis"] = dependency
    result["scans"] = scans
    scan_list = []
    for scan in result.get("scans_list") or []:
        scan_copy = dict(scan)
        if scan_copy.get("module_name") == "dependency_analysis":
            scan_copy["findings"] = disclose_vulnerability_findings(
                scan_copy.get("findings") or [], detailed=detailed
            )
        scan_list.append(scan_copy)
    if "scans_list" in result:
        result["scans_list"] = scan_list
    return sanitize_secrets(result)
