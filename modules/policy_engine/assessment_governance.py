"""
Feature 7A: Standalone Assessment Governance Engine.

Deterministically classifies supplied ModelTrust assessment records into one of
three governance outcomes without executing repository code, calling scanners,
touching databases, or performing network/filesystem I/O:

- APPROVED: Assessment is complete, required information is available,
  provenance and integrity satisfy policy, and no blocking or review findings
  are present.
- REVIEW_REQUIRED: Assessment requires human review (heuristic high/critical
  findings, medium/low findings, incomplete or partial scans, unavailable
  information/tools, unverified provenance, changed or inconclusive integrity,
  or non-malicious unsafe serialization formats under default policy).
- REJECTED: Assessment violates a hard policy gate (confirmed critical/high
  security findings, malicious serialization payload, failed integrity check,
  or failed provenance check).

This module is intentionally decoupled from all scanning modules.
"""
from __future__ import annotations

from copy import deepcopy
from typing import Any, Mapping

POLICY_VERSION = "1.0.0"

OUTCOME_APPROVED = "APPROVED"
OUTCOME_REVIEW_REQUIRED = "REVIEW_REQUIRED"
OUTCOME_REJECTED = "REJECTED"

VALID_OUTCOMES = (OUTCOME_APPROVED, OUTCOME_REVIEW_REQUIRED, OUTCOME_REJECTED)
VALID_MODULE_STATUSES = frozenset({"PASS", "WARNING", "FAIL", "NOT SCANNED"})
VALID_SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL", "UNKNOWN")

_SEVERITY_ALIASES: dict[str, str] = {
    "CRITICAL": "CRITICAL",
    "HIGH": "HIGH",
    "MEDIUM": "MEDIUM",
    "MODERATE": "MEDIUM",
    "LOW": "LOW",
    "INFO": "INFORMATIONAL",
    "INFORMATIONAL": "INFORMATIONAL",
    "NONE": "INFORMATIONAL",
    "UNKNOWN": "UNKNOWN",
}

_CONFIRMED_LABELS = frozenset({"confirmed", "verified", "deterministic", "exact_match"})
_HEURISTIC_LABELS = frozenset({
    "heuristic", "potential", "suspected", "unverified", "informational", "advisory", "coverage",
})

DEFAULT_REQUIRED_MODULES: tuple[str, ...] = (
    "provenance",
    "static_analysis",
    "dependency_analysis",
    "serialization_analysis",
    "secret_analysis",
    "configuration_analysis",
    "integrity",
    "sbom",
)

DEFAULT_POLICY_CONFIG: dict[str, Any] = {
    "policy_version": POLICY_VERSION,
    "required_modules": list(DEFAULT_REQUIRED_MODULES),
    "require_sbom": True,
    "reject_on_confirmed_severities": ["CRITICAL", "HIGH"],
    "reject_on_heuristic_severities": [],
    "review_on_heuristic_severities": ["CRITICAL", "HIGH", "MEDIUM", "LOW"],
    "review_on_confirmed_severities": ["MEDIUM", "LOW"],
    "reject_on_integrity_failure": True,
    "reject_on_provenance_failure": True,
    "reject_on_malicious_serialization": True,
    "unsafe_serialization_action": "REVIEW_REQUIRED",
    "review_on_unverified_provenance": True,
}

# Maps legacy ModelTrust policy_evaluator decisions to governance outcomes.
_LEGACY_TO_GOVERNANCE = {
    "APPROVE": OUTCOME_APPROVED,
    "REVIEW": OUTCOME_REVIEW_REQUIRED,
    "REJECT": OUTCOME_REJECTED,
}
_GOVERNANCE_TO_LEGACY = {v: k for k, v in _LEGACY_TO_GOVERNANCE.items()}


def get_default_policy_config() -> dict[str, Any]:
    """Return an isolated copy of the default governance policy configuration."""
    return deepcopy(DEFAULT_POLICY_CONFIG)


def _normalize_severity(finding: Mapping[str, Any]) -> str:
    raw = finding.get("severity_code")
    if raw is None or str(raw).strip() == "":
        raw = finding.get("severity")
    if raw is None or str(raw).strip() == "":
        return "UNKNOWN"
    return _SEVERITY_ALIASES.get(str(raw).strip().upper(), "UNKNOWN")


def _is_coverage_notice(finding: Mapping[str, Any]) -> bool:
    """Return True only for scanner coverage notices (never confirmed security findings)."""
    if finding.get("confirmed") is True:
        return False
    for key in ("confidence_type", "classification", "finding_type", "evidence_type"):
        value = finding.get(key)
        if value is not None and str(value).strip().lower() in _CONFIRMED_LABELS:
            return False
    category = str(finding.get("category") or "").strip().lower()
    if category == "scanner coverage":
        return True
    title = str(finding.get("title") or "").strip().lower()
    return title.endswith("coverage is partial")


def _classify_confidence(module_name: str, finding: Mapping[str, Any]) -> str:
    """
    Classify a finding deterministically as 'confirmed' or 'heuristic'.

    Explicit finding fields always take precedence over module-level rules.
    """
    if _is_coverage_notice(finding):
        return "heuristic"

    explicit = finding.get("confirmed")
    if isinstance(explicit, bool):
        return "confirmed" if explicit else "heuristic"

    for key in ("confidence_type", "classification", "finding_type", "evidence_type"):
        value = finding.get(key)
        if value is not None:
            label = str(value).strip().lower()
            if label in _CONFIRMED_LABELS:
                return "confirmed"
            if label in _HEURISTIC_LABELS:
                return "heuristic"

    confidence = str(finding.get("confidence") or "").strip().upper()
    severity = _normalize_severity(finding)
    title = str(finding.get("title") or "").strip().lower()
    category = str(finding.get("category") or "").strip().lower()

    if module_name == "dependency_analysis":
        return "confirmed" if finding.get("vuln_id") else "heuristic"

    if module_name == "serialization_analysis":
        if finding.get("malicious") is True:
            return "confirmed"
        if "malicious" in title and "payload" in title:
            return "confirmed"
        return "heuristic"

    if module_name == "static_analysis":
        return "confirmed" if confidence == "HIGH" else "heuristic"

    if module_name == "secret_analysis":
        if category == "exposed secret" and severity in {"CRITICAL", "HIGH"}:
            if confidence in {"LOW", "MEDIUM"}:
                return "heuristic"
            return "confirmed"
        return "heuristic"

    if module_name == "configuration_analysis":
        return "heuristic"

    if module_name == "integrity":
        if severity in {"CRITICAL", "HIGH"} and ("mismatch" in title or "tamper" in title):
            return "confirmed"
        return "heuristic"

    if module_name == "provenance":
        if severity in {"CRITICAL", "HIGH"} and (
            "missing repository ownership" in title or "disabled repository" in title
        ):
            return "confirmed"
        return "heuristic"

    if module_name == "sbom":
        if "schema validation failed" in title:
            return "confirmed"
        return "heuristic"

    return "confirmed" if confidence == "HIGH" else "heuristic"


def _resolve_policy_config(policy_config: Mapping[str, Any] | None) -> dict[str, Any]:
    config = get_default_policy_config()
    if policy_config:
        for key, value in policy_config.items():
            if key in config and key != "policy_version":
                config[key] = deepcopy(value)

    required = list(dict.fromkeys(str(m) for m in (config.get("required_modules") or [])))
    if not config.get("require_sbom", True) and "sbom" in required:
        required.remove("sbom")
    config["required_modules"] = required

    action = str(config.get("unsafe_serialization_action") or OUTCOME_REVIEW_REQUIRED).upper()
    if action in _LEGACY_TO_GOVERNANCE:
        action = _LEGACY_TO_GOVERNANCE[action]
    if action not in (OUTCOME_REVIEW_REQUIRED, OUTCOME_REJECTED):
        action = OUTCOME_REVIEW_REQUIRED
    config["unsafe_serialization_action"] = action

    for list_key in (
        "reject_on_confirmed_severities",
        "reject_on_heuristic_severities",
        "review_on_heuristic_severities",
        "review_on_confirmed_severities",
    ):
        normalized_sevs = set()
        for raw_sev in config.get(list_key) or []:
            key = str(raw_sev).strip().upper()
            normalized_sevs.add(_SEVERITY_ALIASES.get(key, key))
        config[list_key] = sorted(normalized_sevs)

    config["policy_version"] = POLICY_VERSION
    return config


def _extract_assessment_input(
    record: Any,
) -> tuple[str, dict[str, Any] | None, dict[str, Any], list[str]]:
    """
    Normalize input into (input_format, artifact_meta, scans_map, input_issues).

    Supports:
    - Full ModelTrust assessment bundle: {'artifact': {...}, 'scans': {...}, ...}
    - Direct scan-results mapping: {'provenance': {...}, 'static_analysis': {...}, ...}
    """
    if not isinstance(record, Mapping):
        return "invalid", None, {}, ["Assessment record must be a mapping/dict."]

    if not record:
        return "invalid", None, {}, ["Assessment record is empty."]

    if "scans" in record:
        artifact = record.get("artifact")
        artifact_meta = dict(artifact) if isinstance(artifact, Mapping) else None
        raw_scans = record.get("scans")
        if raw_scans is None:
            return "assessment_bundle", artifact_meta, {}, ["Assessment bundle is missing 'scans' data."]
        if not isinstance(raw_scans, Mapping):
            return "invalid", artifact_meta, {}, ["Assessment bundle 'scans' field must be a mapping/dict."]
        return "assessment_bundle", artifact_meta, dict(raw_scans), []

    # Direct scan-results mapping (module_name -> result dict)
    return "scan_results", None, dict(record), []


def _module_partial_reasons(module_name: str, result: Mapping[str, Any]) -> list[str]:
    """Identify evidence that a module executed only partially or inconclusively."""
    reasons: list[str] = []
    raw_details = result.get("raw_details") if isinstance(result.get("raw_details"), Mapping) else {}
    findings = result.get("findings") if isinstance(result.get("findings"), list) else []

    if any(isinstance(f, Mapping) and _is_coverage_notice(f) for f in findings):
        reasons.append(f"{module_name}: scanner reported partial coverage notice")

    if raw_details.get("partial") is True:
        reasons.append(f"{module_name}: partial execution reported")
    if raw_details.get("partial_download") is True:
        reasons.append(f"{module_name}: repository snapshot was partially downloaded")
    if raw_details.get("scan_limited") is True:
        reasons.append(f"{module_name}: scan hit configured traversal limits")

    skipped_large = raw_details.get("skipped_large_files")
    if isinstance(skipped_large, int) and not isinstance(skipped_large, bool) and skipped_large > 0:
        reasons.append(f"{module_name}: skipped {skipped_large} large file(s)")

    unscanned_pickles = raw_details.get("unscanned_pickle_files")
    if isinstance(unscanned_pickles, list) and unscanned_pickles:
        reasons.append(f"{module_name}: {len(unscanned_pickles)} pickle artifact(s) were not scanned")

    parse_errors = raw_details.get("parse_errors")
    if isinstance(parse_errors, list) and parse_errors:
        reasons.append(f"{module_name}: {len(parse_errors)} file(s) failed to parse during scanning")

    if module_name == "integrity":
        if str(raw_details.get("verification_status") or "").upper() == "INCONCLUSIVE":
            reasons.append("integrity: verification status is INCONCLUSIVE")
        file_count = raw_details.get("file_count")
        if isinstance(file_count, int) and not isinstance(file_count, bool) and file_count == 0:
            reasons.append("integrity: zero local files were hashed")

    if module_name == "dependency_analysis":
        osv = raw_details.get("osv")
        if isinstance(osv, Mapping) and osv.get("available") is False:
            reasons.append("dependency_analysis: OSV vulnerability data was unavailable")

    if module_name == "sbom":
        if raw_details.get("cyclonedx_valid") is False:
            reasons.append("sbom: AI-BOM failed CycloneDX schema validation")
        if raw_details.get("sbom_generated") is False:
            reasons.append("sbom: AI-BOM was not generated")

    return sorted(dict.fromkeys(reasons))


def _evaluate_provenance(prov: Mapping[str, Any] | None) -> dict[str, Any]:
    if not isinstance(prov, Mapping):
        return {
            "status": "UNAVAILABLE",
            "module_status": None,
            "provenance_verified": None,
            "independently_verified": False,
            "metadata_retrieved": None,
            "unverifiable_fields": [],
            "notes": ["Provenance assessment record is missing."],
        }

    module_status = str(prov.get("status") or "").strip().upper() or None
    raw_details = prov.get("raw_details") if isinstance(prov.get("raw_details"), Mapping) else {}
    metadata_retrieved = raw_details.get("metadata_retrieved")
    independently_verified = bool(raw_details.get("independently_verified", False))
    unverifiable = sorted(
        str(x) for x in (raw_details.get("unverifiable_fields") or [])
    ) if isinstance(raw_details.get("unverifiable_fields"), list) else []

    if "provenance_verified" in raw_details:
        prov_verified: bool | None = bool(raw_details["provenance_verified"])
    elif "verified" in prov:
        prov_verified = bool(prov["verified"])
    elif module_status == "PASS":
        prov_verified = True
    else:
        prov_verified = False if module_status in {"WARNING", "FAIL"} else None

    notes: list[str] = []
    if module_status == "FAIL":
        status = "FAILED"
        notes.append("Provenance check failed (e.g., missing ownership or disabled repository).")
    elif module_status == "NOT SCANNED" or module_status is None or metadata_retrieved is False:
        status = "UNAVAILABLE"
        notes.append("Provenance metadata was unavailable or not scanned.")
    elif prov_verified is False:
        status = "UNVERIFIED"
        notes.append("Repository provenance could not be verified.")
    elif module_status == "WARNING":
        status = "WARNING"
        notes.append("Provenance metadata produced warnings requiring review.")
    elif module_status == "PASS":
        status = "PASS"
        if not independently_verified:
            notes.append(
                "Platform-reported provenance checks passed; independent cryptographic publisher verification is not asserted."
            )
    else:
        status = "UNAVAILABLE"
        notes.append(f"Unrecognized provenance status '{module_status}'.")

    return {
        "status": status,
        "module_status": module_status,
        "provenance_verified": prov_verified,
        "independently_verified": independently_verified,
        "metadata_retrieved": metadata_retrieved if isinstance(metadata_retrieved, bool) else None,
        "unverifiable_fields": unverifiable,
        "notes": notes,
    }


def _evaluate_integrity(integ: Mapping[str, Any] | None) -> dict[str, Any]:
    if not isinstance(integ, Mapping):
        return {
            "status": "UNAVAILABLE",
            "module_status": None,
            "composite_hash_present": False,
            "partial": False,
            "comparison_status": None,
            "notes": ["Integrity assessment record is missing."],
        }

    module_status = str(integ.get("status") or "").strip().upper() or None
    raw_details = integ.get("raw_details") if isinstance(integ.get("raw_details"), Mapping) else {}
    composite_hash_present = bool(raw_details.get("composite_hash"))
    partial = bool(raw_details.get("partial") or raw_details.get("partial_download"))
    verification = raw_details.get("verification") if isinstance(raw_details.get("verification"), Mapping) else {}
    verification_status = str(raw_details.get("verification_status") or "").strip().upper()
    comparison_status = str(raw_details.get("comparison") or "").strip() or None
    notes: list[str] = []

    if module_status == "FAIL" or verification.get("tampered") is True or raw_details.get("integrity_failed") is True:
        status = "FAILED"
        notes.append(str(integ.get("summary") or "Integrity verification failed (hash mismatch or tampering detected)."))
    elif module_status == "NOT SCANNED" or module_status is None:
        status = "UNAVAILABLE"
        notes.append("Integrity check was unavailable or not scanned.")
    elif partial or verification_status == "INCONCLUSIVE" or verification.get("inconclusive") is True:
        status = "INCONCLUSIVE"
        notes.append(str(integ.get("summary") or "Integrity snapshot is partial or inconclusive."))
    elif isinstance(raw_details.get("file_count"), int) and not isinstance(raw_details.get("file_count"), bool) and raw_details.get("file_count") == 0:
        status = "INCONCLUSIVE"
        notes.append("Integrity check hashed zero local files.")
    elif module_status == "WARNING" or (verification and verification.get("verified") is False):
        status = "CHANGED"
        notes.append(str(integ.get("summary") or "Integrity comparison detected changes from the baseline."))
    elif module_status == "PASS":
        if verification.get("verified") is True or raw_details.get("verified") is True:
            status = "VERIFIED"
            notes.append("Artifact hashes matched the reference baseline.")
        elif composite_hash_present:
            status = "BASELINE_GENERATED"
            notes.append("Complete SHA-256 baseline generated; no prior baseline was supplied for comparison.")
        else:
            status = "INCONCLUSIVE"
            notes.append("Integrity check reported PASS without a composite SHA-256 hash or baseline verification.")
    else:
        status = "UNAVAILABLE"
        notes.append(f"Unrecognized integrity status '{module_status}'.")

    return {
        "status": status,
        "module_status": module_status,
        "composite_hash_present": composite_hash_present,
        "partial": partial,
        "comparison_status": comparison_status,
        "notes": notes,
    }


def evaluate_assessment_governance(
    assessment_record: Any,
    policy_config: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """
    Deterministically evaluate an assessment record against governance policy rules.

    Args:
        assessment_record: Either a full ModelTrust assessment bundle
            (containing ``artifact`` and ``scans``) or a direct mapping of
            ``module_name -> scan_result_dict``.
        policy_config: Optional partial policy overrides (default rules are
            never mutated, and incomplete assessments can never be APPROVED).

    Returns:
        Structured governance decision dict containing:
        ``decision``, ``policy_version``, ``reasons``, ``finding_summaries``,
        ``completeness``, ``availability``, ``provenance_status``,
        ``integrity_status``, ``assessment_id``, ``risk_classification``,
        and ``policy_snapshot``.
    """
    config = _resolve_policy_config(policy_config)
    input_format, artifact_meta, scans, input_issues = _extract_assessment_input(assessment_record)
    assessment_id = str(artifact_meta.get("assessment_id")) if artifact_meta and artifact_meta.get("assessment_id") else None

    reasons: list[dict[str, Any]] = []

    def _add_reason(
        rule_id: str,
        category: str,
        module: str,
        outcome: str,
        severity: str,
        confidence_type: str,
        message: str,
    ) -> None:
        reasons.append({
            "rule_id": rule_id,
            "category": category,
            "module": module,
            "outcome": outcome,
            "severity": severity,
            "confidence_type": confidence_type,
            "message": message,
        })

    # 1. Input validity & availability tracking
    unavailable_modules: list[str] = []
    invalid_modules: list[str] = []
    unavailable_tools: list[str] = []
    information_gaps: list[str] = list(input_issues)

    for issue in input_issues:
        _add_reason(
            rule_id="GOV-INPUT-INVALID",
            category="availability",
            module="assessment",
            outcome=OUTCOME_REVIEW_REQUIRED,
            severity="MEDIUM",
            confidence_type="system",
            message=issue,
        )

    if artifact_meta is not None:
        art_status = str(artifact_meta.get("status") or "").strip().upper()
        if art_status != "COMPLETED":
            gap = (
                f"Assessment lifecycle status is '{art_status}' rather than 'COMPLETED'."
                if art_status
                else "Assessment lifecycle status is missing."
            )
            information_gaps.append(gap)
            _add_reason(
                rule_id="GOV-ASSESSMENT-STATUS",
                category="completeness",
                module="assessment",
                outcome=OUTCOME_REVIEW_REQUIRED,
                severity="MEDIUM",
                confidence_type="system",
                message=gap,
            )

    # 2. Completeness evaluation across required modules
    required_modules: list[str] = list(config["required_modules"])
    completed_modules: list[str] = []
    partial_modules: list[str] = []
    missing_modules: list[str] = []
    not_scanned_modules: list[str] = []
    completeness_issues: list[str] = []

    if artifact_meta is not None:
        art_status = str(artifact_meta.get("status") or "").strip().upper()
        if art_status != "COMPLETED":
            completeness_issues.append(
                f"assessment status is '{art_status}'" if art_status else "assessment status is missing"
            )

    all_module_names = sorted(set(required_modules) | set(scans.keys()))
    for mod in all_module_names:
        res = scans.get(mod)
        is_required = mod in required_modules

        if mod not in scans or res is None:
            if is_required:
                missing_modules.append(mod)
                unavailable_modules.append(mod)
                msg = f"Required assessment module '{mod}' is missing."
                completeness_issues.append(msg)
                _add_reason(
                    rule_id="GOV-COMP-MISSING",
                    category="completeness",
                    module=mod,
                    outcome=OUTCOME_REVIEW_REQUIRED,
                    severity="MEDIUM",
                    confidence_type="system",
                    message=msg,
                )
            continue

        if not isinstance(res, Mapping):
            invalid_modules.append(mod)
            if is_required:
                missing_modules.append(mod)
            msg = f"Module '{mod}' result is malformed (expected mapping/dict)."
            information_gaps.append(msg)
            completeness_issues.append(msg)
            _add_reason(
                rule_id="GOV-AVAIL-INVALID",
                category="availability",
                module=mod,
                outcome=OUTCOME_REVIEW_REQUIRED,
                severity="MEDIUM",
                confidence_type="system",
                message=msg,
            )
            continue

        status = str(res.get("status") or "").strip().upper()
        if res.get("tool_available") is False:
            unavailable_tools.append(mod)

        if status not in VALID_MODULE_STATUSES:
            invalid_modules.append(mod)
            if is_required:
                not_scanned_modules.append(mod)
            msg = f"Module '{mod}' has missing or unrecognized status '{status or 'EMPTY'}'."
            information_gaps.append(msg)
            completeness_issues.append(msg)
            _add_reason(
                rule_id="GOV-AVAIL-STATUS",
                category="availability",
                module=mod,
                outcome=OUTCOME_REVIEW_REQUIRED,
                severity="MEDIUM",
                confidence_type="system",
                message=msg,
            )
            continue

        if status == "NOT SCANNED":
            unavailable_modules.append(mod)
            if is_required:
                not_scanned_modules.append(mod)
                msg = f"Required assessment module '{mod}' was NOT SCANNED."
                completeness_issues.append(msg)
                _add_reason(
                    rule_id="GOV-COMP-NOT-SCANNED",
                    category="completeness",
                    module=mod,
                    outcome=OUTCOME_REVIEW_REQUIRED,
                    severity="MEDIUM",
                    confidence_type="system",
                    message=msg,
                )
            else:
                information_gaps.append(f"Optional module '{mod}' was NOT SCANNED.")
            continue

        if res.get("tool_available") is False:
            msg = f"Scanner tool for module '{mod}' was reported unavailable."
            information_gaps.append(msg)
            _add_reason(
                rule_id="GOV-AVAIL-TOOL",
                category="availability",
                module=mod,
                outcome=OUTCOME_REVIEW_REQUIRED,
                severity="MEDIUM",
                confidence_type="system",
                message=msg,
            )

        mod_partial_reasons = _module_partial_reasons(mod, res)
        if mod == "sbom":
            sbom_raw = res.get("raw_details") if isinstance(res.get("raw_details"), Mapping) else {}
            if str(sbom_raw.get("completeness") or "").strip().lower() == "partial":
                mod_partial_reasons.append("sbom: AI-BOM completeness is partial")

        if mod_partial_reasons:
            if is_required:
                partial_modules.append(mod)
                completeness_issues.extend(mod_partial_reasons)
            for reason_text in mod_partial_reasons:
                _add_reason(
                    rule_id="GOV-COMP-PARTIAL",
                    category="completeness",
                    module=mod,
                    outcome=OUTCOME_REVIEW_REQUIRED,
                    severity="LOW",
                    confidence_type="system",
                    message=f"Incomplete scan coverage ({reason_text}).",
                )
        elif is_required:
            completed_modules.append(mod)

    # 3. Findings aggregation & severity / confidence evaluation
    by_severity = {sev: 0 for sev in VALID_SEVERITIES}
    by_confidence = {"confirmed": 0, "heuristic": 0}
    by_module: dict[str, dict[str, Any]] = {}
    summarized_findings: list[dict[str, Any]] = []
    confirmed_high_or_critical = 0
    heuristic_high_or_critical = 0
    coverage_notices = 0

    reject_confirmed = set(config["reject_on_confirmed_severities"])
    reject_heuristic = set(config["reject_on_heuristic_severities"])
    review_confirmed = set(config["review_on_confirmed_severities"])
    review_heuristic = set(config["review_on_heuristic_severities"])

    for mod in all_module_names:
        res = scans.get(mod)
        if not isinstance(res, Mapping):
            continue
        mod_status = str(res.get("status") or "").strip().upper()
        findings = res.get("findings")
        if findings is None:
            findings = []
        elif not isinstance(findings, list):
            information_gaps.append(f"Module '{mod}' findings field is not a list.")
            _add_reason(
                rule_id="GOV-AVAIL-FINDINGS",
                category="availability",
                module=mod,
                outcome=OUTCOME_REVIEW_REQUIRED,
                severity="MEDIUM",
                confidence_type="system",
                message=f"Module '{mod}' findings payload is malformed (expected list).",
            )
            findings = []

        if mod_status == "NOT SCANNED":
            # Do not double-count NOT SCANNED placeholder entries as security findings.
            continue

        mod_sev_counts = {sev: 0 for sev in VALID_SEVERITIES}
        mod_confirmed = 0
        mod_heuristic = 0
        mod_total = 0
        mod_emitted_reason = False

        for item in findings:
            if not isinstance(item, Mapping):
                information_gaps.append(f"Module '{mod}' contains a malformed finding entry.")
                _add_reason(
                    rule_id="GOV-AVAIL-FINDING-ITEM",
                    category="availability",
                    module=mod,
                    outcome=OUTCOME_REVIEW_REQUIRED,
                    severity="LOW",
                    confidence_type="system",
                    message=f"Module '{mod}' contains a malformed non-object finding entry.",
                )
                continue

            severity = _normalize_severity(item)
            is_coverage = _is_coverage_notice(item)
            confidence_type = _classify_confidence(mod, item)
            title = str(item.get("title") or "Security finding")
            category = str(item.get("category") or mod)
            file_path = str(item["file"]) if item.get("file") is not None else None
            line_no = item.get("line") if isinstance(item.get("line"), int) and not isinstance(item.get("line"), bool) else None
            vuln_id = str(item["vuln_id"]) if item.get("vuln_id") else None

            mod_total += 1
            by_severity[severity] += 1
            mod_sev_counts[severity] += 1
            if confidence_type == "confirmed":
                by_confidence["confirmed"] += 1
                mod_confirmed += 1
            else:
                by_confidence["heuristic"] += 1
                mod_heuristic += 1

            if is_coverage:
                coverage_notices += 1
            elif severity in {"CRITICAL", "HIGH"}:
                if confidence_type == "confirmed":
                    confirmed_high_or_critical += 1
                else:
                    heuristic_high_or_critical += 1

            summarized_findings.append({
                "module": mod,
                "title": title,
                "category": category,
                "severity": severity,
                "confidence_type": confidence_type,
                "is_coverage_notice": is_coverage,
                "file": file_path,
                "line": line_no,
                "vuln_id": vuln_id,
            })

            if is_coverage:
                # Already tracked as partial coverage under completeness rules.
                continue

            if severity == "INFORMATIONAL":
                continue

            if severity == "UNKNOWN":
                _add_reason(
                    rule_id="GOV-SEV-UNKNOWN",
                    category="severity",
                    module=mod,
                    outcome=OUTCOME_REVIEW_REQUIRED,
                    severity="MEDIUM",
                    confidence_type=confidence_type,
                    message=f"Finding '{title}' in '{mod}' has unknown severity and requires review.",
                )
                mod_emitted_reason = True
            elif confidence_type == "confirmed":
                if severity in reject_confirmed:
                    _add_reason(
                        rule_id="GOV-CONF-SEV-REJECT",
                        category="severity",
                        module=mod,
                        outcome=OUTCOME_REJECTED,
                        severity=severity,
                        confidence_type="confirmed",
                        message=f"Confirmed {severity} finding in '{mod}': {title}.",
                    )
                    mod_emitted_reason = True
                elif severity in review_confirmed:
                    _add_reason(
                        rule_id="GOV-CONF-SEV-REVIEW",
                        category="severity",
                        module=mod,
                        outcome=OUTCOME_REVIEW_REQUIRED,
                        severity=severity,
                        confidence_type="confirmed",
                        message=f"Confirmed {severity} finding in '{mod}' requires review: {title}.",
                    )
                    mod_emitted_reason = True
            else:
                if severity in reject_heuristic:
                    _add_reason(
                        rule_id="GOV-HEUR-SEV-REJECT",
                        category="confidence",
                        module=mod,
                        outcome=OUTCOME_REJECTED,
                        severity=severity,
                        confidence_type="heuristic",
                        message=f"Heuristic {severity} finding in '{mod}': {title}.",
                    )
                    mod_emitted_reason = True
                elif severity in review_heuristic:
                    _add_reason(
                        rule_id="GOV-HEUR-SEV-REVIEW",
                        category="confidence",
                        module=mod,
                        outcome=OUTCOME_REVIEW_REQUIRED,
                        severity=severity,
                        confidence_type="heuristic",
                        message=f"Heuristic {severity} finding in '{mod}' requires manual triage: {title}.",
                    )
                    mod_emitted_reason = True

        # Safeguard for modules reporting FAIL/WARNING without actionable findings
        if mod_status == "FAIL" and not mod_emitted_reason and mod not in {"integrity", "provenance"}:
            _add_reason(
                rule_id="GOV-MOD-FAIL",
                category="severity",
                module=mod,
                outcome=OUTCOME_REVIEW_REQUIRED,
                severity=str(res.get("severity") or "HIGH").upper()
                if str(res.get("severity") or "").upper() in VALID_SEVERITIES
                else "HIGH",
                confidence_type="system",
                message=f"Module '{mod}' reported status FAIL without actionable findings.",
            )
        elif (
            mod_status == "WARNING"
            and not mod_emitted_reason
            and mod not in {"integrity", "provenance"}
            and not _module_partial_reasons(mod, res)
        ):
            _add_reason(
                rule_id="GOV-MOD-WARNING",
                category="severity",
                module=mod,
                outcome=OUTCOME_REVIEW_REQUIRED,
                severity=str(res.get("severity") or "MEDIUM").upper()
                if str(res.get("severity") or "").upper() in VALID_SEVERITIES
                else "MEDIUM",
                confidence_type="system",
                message=f"Module '{mod}' reported status WARNING without actionable findings.",
            )

        if mod_total > 0 or mod_status in VALID_MODULE_STATUSES:
            by_module[mod] = {
                "total": mod_total,
                "confirmed": mod_confirmed,
                "heuristic": mod_heuristic,
                "by_severity": mod_sev_counts,
            }

    # 4. Serialization safety flags
    serial = scans.get("serialization_analysis")
    if isinstance(serial, Mapping) and str(serial.get("status") or "").upper() != "NOT SCANNED":
        serial_details = serial.get("raw_details") if isinstance(serial.get("raw_details"), Mapping) else {}
        if serial_details.get("malicious_detected") is True and config.get("reject_on_malicious_serialization", True):
            _add_reason(
                rule_id="GOV-SER-MALICIOUS",
                category="serialization",
                module="serialization_analysis",
                outcome=OUTCOME_REJECTED,
                severity="CRITICAL",
                confidence_type="confirmed",
                message="Malicious serialization payload confirmed in model artifact.",
            )
        elif serial_details.get("unsafe_format_detected") is True:
            action = config["unsafe_serialization_action"]
            _add_reason(
                rule_id="GOV-SER-UNSAFE-FORMAT",
                category="serialization",
                module="serialization_analysis",
                outcome=action,
                severity="HIGH" if action == OUTCOME_REJECTED else "MEDIUM",
                confidence_type="heuristic",
                message=(
                    "Unsafe serialization format detected without confirmed malicious payload; "
                    f"policy mandates {action}."
                ),
            )

    # 5. Provenance & Integrity evaluation
    provenance_status = _evaluate_provenance(scans.get("provenance"))
    if provenance_status["status"] == "FAILED" and config.get("reject_on_provenance_failure", True):
        _add_reason(
            rule_id="GOV-PROV-FAIL",
            category="provenance",
            module="provenance",
            outcome=OUTCOME_REJECTED,
            severity="HIGH",
            confidence_type="confirmed",
            message="Repository provenance verification failed.",
        )
    elif provenance_status["status"] == "UNAVAILABLE":
        if "provenance" not in missing_modules and "provenance" not in not_scanned_modules:
            _add_reason(
                rule_id="GOV-PROV-UNAVAILABLE",
                category="provenance",
                module="provenance",
                outcome=OUTCOME_REVIEW_REQUIRED,
                severity="MEDIUM",
                confidence_type="system",
                message="Provenance metadata is unavailable; manual verification required.",
            )
    elif provenance_status["status"] == "UNVERIFIED" and config.get("review_on_unverified_provenance", True):
        _add_reason(
            rule_id="GOV-PROV-UNVERIFIED",
            category="provenance",
            module="provenance",
            outcome=OUTCOME_REVIEW_REQUIRED,
            severity="MEDIUM",
            confidence_type="heuristic",
            message="Repository provenance is unverified; manual verification required.",
        )
    elif provenance_status["status"] == "WARNING":
        _add_reason(
            rule_id="GOV-PROV-WARNING",
            category="provenance",
            module="provenance",
            outcome=OUTCOME_REVIEW_REQUIRED,
            severity="LOW",
            confidence_type="heuristic",
            message="Repository provenance reported warnings; review metadata findings before approval.",
        )

    integrity_status = _evaluate_integrity(scans.get("integrity"))
    if integrity_status["status"] == "FAILED" and config.get("reject_on_integrity_failure", True):
        _add_reason(
            rule_id="GOV-INT-FAIL",
            category="integrity",
            module="integrity",
            outcome=OUTCOME_REJECTED,
            severity="CRITICAL",
            confidence_type="confirmed",
            message=integrity_status["notes"][0],
        )
    elif integrity_status["status"] == "INCONCLUSIVE":
        _add_reason(
            rule_id="GOV-INT-INCONCLUSIVE",
            category="integrity",
            module="integrity",
            outcome=OUTCOME_REVIEW_REQUIRED,
            severity="MEDIUM",
            confidence_type="system",
            message=integrity_status["notes"][0],
        )
    elif integrity_status["status"] == "CHANGED":
        _add_reason(
            rule_id="GOV-INT-CHANGED",
            category="integrity",
            module="integrity",
            outcome=OUTCOME_REVIEW_REQUIRED,
            severity="MEDIUM",
            confidence_type="heuristic",
            message=integrity_status["notes"][0],
        )

    # 6. Build completeness & availability summaries
    expected_count = len(required_modules)
    if expected_count == 0:
        completeness_status = "INCOMPLETE"
        completeness_score = 0.0
        is_complete = False
        completeness_issues.append("No required modules are configured for completeness verification.")
        _add_reason(
            rule_id="GOV-COMP-NO-MODULES",
            category="completeness",
            module="assessment",
            outcome=OUTCOME_REVIEW_REQUIRED,
            severity="MEDIUM",
            confidence_type="system",
            message="Cannot establish completeness with zero required modules.",
        )
    elif input_format == "invalid" or missing_modules or not_scanned_modules:
        completeness_status = "INCOMPLETE"
        completeness_score = round(len(completed_modules) / expected_count, 4)
        is_complete = False
    elif partial_modules or completeness_issues:
        completeness_status = "PARTIAL"
        completeness_score = round(len(completed_modules) / expected_count, 4)
        is_complete = False
    else:
        completeness_status = "COMPLETE"
        completeness_score = 1.0
        is_complete = True

    if input_format == "invalid" or (not scans and not missing_modules):
        availability_status = "UNAVAILABLE"
    elif unavailable_modules or invalid_modules or unavailable_tools or information_gaps:
        availability_status = "PARTIAL"
    else:
        availability_status = "AVAILABLE"

    # Sort reasons & findings deterministically
    summarized_findings.sort(
        key=lambda f: (
            VALID_SEVERITIES.index(f["severity"]),
            0 if f["confidence_type"] == "confirmed" else 1,
            f["module"],
            f["title"],
            f["file"] or "",
            f["line"] or 0,
        )
    )
    reasons.sort(
        key=lambda r: (
            0 if r["outcome"] == OUTCOME_REJECTED else 1,
            VALID_SEVERITIES.index(r["severity"]) if r["severity"] in VALID_SEVERITIES else len(VALID_SEVERITIES),
            r["rule_id"],
            r["module"],
            r["message"],
        )
    )

    # Deduplicate identical reasons while preserving deterministic order
    seen_reason_keys: set[tuple[str, str, str, str]] = set()
    unique_reasons: list[dict[str, Any]] = []
    for reason in reasons:
        key = (reason["rule_id"], reason["module"], reason["outcome"], reason["message"])
        if key not in seen_reason_keys:
            seen_reason_keys.add(key)
            unique_reasons.append(reason)

    # 7. Final deterministic decision & risk classification
    # Invariant: incomplete assessments can NEVER be APPROVED.
    has_reject = any(r["outcome"] == OUTCOME_REJECTED for r in unique_reasons)
    has_review = any(r["outcome"] == OUTCOME_REVIEW_REQUIRED for r in unique_reasons)

    if has_reject:
        decision = OUTCOME_REJECTED
        has_critical = any(
            r["outcome"] == OUTCOME_REJECTED and r["severity"] == "CRITICAL"
            for r in unique_reasons
        )
        risk_classification = "CRITICAL" if has_critical else "HIGH"
    elif has_review or not is_complete or availability_status != "AVAILABLE":
        decision = OUTCOME_REVIEW_REQUIRED
        has_high_or_med = any(r["severity"] in {"CRITICAL", "HIGH", "MEDIUM"} for r in unique_reasons)
        risk_classification = "MEDIUM" if has_high_or_med else "LOW"
    else:
        decision = OUTCOME_APPROVED
        risk_classification = "LOW"
        unique_reasons.append({
            "rule_id": "GOV-APPROVED",
            "category": "governance",
            "module": "assessment",
            "outcome": OUTCOME_APPROVED,
            "severity": "INFORMATIONAL",
            "confidence_type": "system",
            "message": (
                "Assessment is complete, required information is available, provenance and "
                "integrity meet policy requirements, and no blocking or review findings exist."
            ),
        })

    return {
        "decision": decision,
        "policy_version": POLICY_VERSION,
        "reasons": unique_reasons,
        "finding_summaries": {
            "total": len(summarized_findings),
            "by_severity": by_severity,
            "by_confidence": by_confidence,
            "by_module": by_module,
            "confirmed_high_or_critical": confirmed_high_or_critical,
            "heuristic_high_or_critical": heuristic_high_or_critical,
            "coverage_notices": coverage_notices,
            "findings": summarized_findings,
        },
        "completeness": {
            "status": completeness_status,
            "is_complete": is_complete,
            "score": completeness_score,
            "required_modules": required_modules,
            "completed_modules": sorted(completed_modules),
            "partial_modules": sorted(partial_modules),
            "missing_modules": sorted(missing_modules),
            "not_scanned_modules": sorted(not_scanned_modules),
            "issues": sorted(dict.fromkeys(completeness_issues)),
        },
        "availability": {
            "status": availability_status,
            "input_format": input_format,
            "assessment_metadata_available": artifact_meta is not None,
            "unavailable_modules": sorted(dict.fromkeys(unavailable_modules)),
            "invalid_modules": sorted(dict.fromkeys(invalid_modules)),
            "unavailable_tools": sorted(dict.fromkeys(unavailable_tools)),
            "information_gaps": sorted(dict.fromkeys(information_gaps)),
        },
        "provenance_status": provenance_status,
        "integrity_status": integrity_status,
        "assessment_id": assessment_id,
        "risk_classification": risk_classification,
        "policy_snapshot": config,
    }


def evaluate_assessment_bundle(
    bundle: Mapping[str, Any],
    policy_config: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Convenience wrapper evaluating a full ModelTrust assessment bundle."""
    return evaluate_assessment_governance(bundle, policy_config=policy_config)


def to_legacy_policy_decision(governance_decision: Mapping[str, Any]) -> str:
    """Map a governance outcome back to ModelTrust's legacy APPROVE/REVIEW/REJECT label."""
    outcome = str(governance_decision.get("decision") or "").upper()
    return _GOVERNANCE_TO_LEGACY.get(outcome, "REVIEW")
