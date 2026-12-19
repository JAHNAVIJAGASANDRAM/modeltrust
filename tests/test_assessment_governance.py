"""Feature 7A unit tests for the standalone Assessment Governance Engine.

All inputs are synthetic and isolated; no databases, networks, or scanners are used.
"""
from copy import deepcopy
import json
import tempfile
import unittest
from pathlib import Path

import database.db as artifact_db
from modules.policy_engine import (
    DEFAULT_REQUIRED_MODULES,
    OUTCOME_APPROVED,
    OUTCOME_REJECTED,
    OUTCOME_REVIEW_REQUIRED,
    POLICY_VERSION,
    evaluate_assessment_bundle,
    evaluate_assessment_governance,
    get_default_policy_config,
    to_legacy_policy_decision,
)


def _clean_scans() -> dict[str, dict]:
    """Build a complete, clean synthetic scan-results mapping."""
    return {
        "provenance": {
            "status": "PASS",
            "verified": True,
            "severity": "NONE",
            "summary": "Provenance checks passed.",
            "findings": [],
            "raw_details": {
                "metadata_retrieved": True,
                "provenance_verified": True,
                "independently_verified": False,
                "unverifiable_fields": [],
            },
            "tool_available": True,
        },
        "static_analysis": {
            "status": "PASS",
            "severity": "NONE",
            "summary": "No Bandit issues found.",
            "findings": [],
            "raw_details": {"python_files_found": 3, "parse_errors": []},
            "tool_available": True,
        },
        "dependency_analysis": {
            "status": "PASS",
            "severity": "NONE",
            "summary": "No vulnerabilities found.",
            "findings": [],
            "raw_details": {"osv": {"available": True, "executed": True}},
            "tool_available": True,
        },
        "serialization_analysis": {
            "status": "PASS",
            "severity": "NONE",
            "summary": "Only safe formats detected.",
            "findings": [],
            "raw_details": {
                "malicious_detected": False,
                "unsafe_format_detected": False,
                "unscanned_pickle_files": [],
            },
            "tool_available": True,
        },
        "secret_analysis": {
            "status": "PASS",
            "severity": "NONE",
            "summary": "No secrets detected.",
            "findings": [],
            "raw_details": {"scanned_files": 5, "skipped_large_files": 0, "scan_limited": False},
            "tool_available": True,
        },
        "configuration_analysis": {
            "status": "PASS",
            "severity": "NONE",
            "summary": "No risky config patterns found.",
            "findings": [],
            "raw_details": {"scanned_files": 2, "skipped_large_files": 0},
            "tool_available": True,
        },
        "integrity": {
            "status": "PASS",
            "severity": "NONE",
            "summary": "Complete SHA-256 baseline generated.",
            "findings": [],
            "raw_details": {
                "composite_hash": "a" * 64,
                "file_count": 5,
                "partial": False,
                "partial_download": False,
                "verified": False,
                "comparison": "not available; no earlier assessment supplied",
            },
            "tool_available": True,
        },
        "sbom": {
            "status": "PASS",
            "severity": "NONE",
            "summary": "AI-BOM generated.",
            "findings": [],
            "raw_details": {
                "sbom_generated": True,
                "cyclonedx_valid": True,
                "completeness": "complete",
            },
            "tool_available": True,
        },
    }


def _clean_bundle() -> dict:
    return {
        "artifact": {
            "assessment_id": "MT-SYNTH-001",
            "status": "COMPLETED",
            "repository_url": "https://github.com/acme/safe-model",
        },
        "scans": _clean_scans(),
    }


class AssessmentGovernanceTests(unittest.TestCase):
    def test_clean_complete_assessment_is_approved(self):
        result = evaluate_assessment_governance(_clean_bundle())
        self.assertEqual(result["decision"], OUTCOME_APPROVED)
        self.assertEqual(result["policy_version"], POLICY_VERSION)
        self.assertEqual(result["assessment_id"], "MT-SYNTH-001")
        self.assertEqual(result["risk_classification"], "LOW")
        self.assertTrue(result["completeness"]["is_complete"])
        self.assertEqual(result["completeness"]["status"], "COMPLETE")
        self.assertEqual(result["completeness"]["score"], 1.0)
        self.assertEqual(result["availability"]["status"], "AVAILABLE")
        self.assertEqual(result["provenance_status"]["status"], "PASS")
        self.assertFalse(result["provenance_status"]["independently_verified"])
        self.assertEqual(result["integrity_status"]["status"], "BASELINE_GENERATED")
        self.assertEqual(result["finding_summaries"]["total"], 0)
        self.assertEqual(to_legacy_policy_decision(result), "APPROVE")

    def test_informational_findings_alone_do_not_block_approval(self):
        scans = _clean_scans()
        scans["dependency_analysis"]["findings"] = [
            {"title": "Informational note", "severity": "Informational", "severity_code": "INFORMATIONAL"}
        ]
        result = evaluate_assessment_governance(scans)
        self.assertEqual(result["decision"], OUTCOME_APPROVED)
        self.assertEqual(result["finding_summaries"]["total"], 1)
        self.assertEqual(result["finding_summaries"]["by_severity"]["INFORMATIONAL"], 1)

    def test_confirmed_high_vulnerability_is_rejected(self):
        scans = _clean_scans()
        scans["dependency_analysis"]["status"] = "FAIL"
        scans["dependency_analysis"]["findings"] = [
            {
                "title": "pkg==1.0.0 — GHSA-0001",
                "vuln_id": "GHSA-0001",
                "severity": "High",
                "severity_code": "HIGH",
            }
        ]
        result = evaluate_assessment_governance(scans)
        self.assertEqual(result["decision"], OUTCOME_REJECTED)
        self.assertEqual(result["risk_classification"], "HIGH")
        self.assertEqual(result["finding_summaries"]["by_confidence"]["confirmed"], 1)
        self.assertEqual(result["finding_summaries"]["confirmed_high_or_critical"], 1)
        self.assertTrue(any(r["rule_id"] == "GOV-CONF-SEV-REJECT" for r in result["reasons"]))
        self.assertEqual(to_legacy_policy_decision(result), "REJECT")

    def test_heuristic_high_finding_requires_review_not_reject(self):
        scans = _clean_scans()
        scans["configuration_analysis"]["status"] = "WARNING"
        scans["configuration_analysis"]["findings"] = [
            {
                "title": "Subprocess launched with shell=True",
                "category": "Repository Configuration",
                "severity": "High",
                "severity_code": "HIGH",
                "file": "setup.py",
                "line": 12,
            }
        ]
        result = evaluate_assessment_governance(scans)
        self.assertEqual(result["decision"], OUTCOME_REVIEW_REQUIRED)
        self.assertEqual(result["finding_summaries"]["by_confidence"]["heuristic"], 1)
        self.assertEqual(result["finding_summaries"]["confirmed_high_or_critical"], 0)
        self.assertEqual(result["finding_summaries"]["heuristic_high_or_critical"], 1)
        self.assertTrue(any(r["rule_id"] == "GOV-HEUR-SEV-REVIEW" for r in result["reasons"]))
        self.assertEqual(to_legacy_policy_decision(result), "REVIEW")

    def test_explicit_confirmed_flag_overrides_module_default(self):
        scans = _clean_scans()
        scans["secret_analysis"]["status"] = "WARNING"
        scans["secret_analysis"]["findings"] = [
            {
                "title": "Possible credential",
                "category": "Exposed Secret",
                "severity_code": "HIGH",
                "confirmed": False,
            }
        ]
        heuristic_result = evaluate_assessment_governance(scans)
        self.assertEqual(heuristic_result["decision"], OUTCOME_REVIEW_REQUIRED)
        self.assertEqual(heuristic_result["finding_summaries"]["by_confidence"]["heuristic"], 1)

        scans["secret_analysis"]["findings"][0]["confirmed"] = True
        confirmed_result = evaluate_assessment_governance(scans)
        self.assertEqual(confirmed_result["decision"], OUTCOME_REJECTED)
        self.assertEqual(confirmed_result["finding_summaries"]["by_confidence"]["confirmed"], 1)

    def test_bandit_confidence_separates_confirmed_and_heuristic_sast(self):
        scans = _clean_scans()
        scans["static_analysis"]["status"] = "FAIL"
        scans["static_analysis"]["findings"] = [
            {"title": "[B602] subprocess_popen_with_shell_equals_true", "severity_code": "HIGH", "confidence": "LOW"}
        ]
        low_conf = evaluate_assessment_governance(scans)
        self.assertEqual(low_conf["decision"], OUTCOME_REVIEW_REQUIRED)

        scans["static_analysis"]["findings"][0]["confidence"] = "HIGH"
        high_conf = evaluate_assessment_governance(scans)
        self.assertEqual(high_conf["decision"], OUTCOME_REJECTED)

    def test_missing_or_not_scanned_module_blocks_approval(self):
        missing = _clean_scans()
        del missing["sbom"]
        res_missing = evaluate_assessment_governance(missing)
        self.assertEqual(res_missing["decision"], OUTCOME_REVIEW_REQUIRED)
        self.assertFalse(res_missing["completeness"]["is_complete"])
        self.assertEqual(res_missing["completeness"]["status"], "INCOMPLETE")
        self.assertIn("sbom", res_missing["completeness"]["missing_modules"])

        not_scanned = _clean_scans()
        not_scanned["static_analysis"]["status"] = "NOT SCANNED"
        not_scanned["static_analysis"]["tool_available"] = False
        not_scanned["static_analysis"]["findings"] = [{"title": "Bandit unavailable", "severity": "MEDIUM"}]
        res_ns = evaluate_assessment_governance(not_scanned)
        self.assertEqual(res_ns["decision"], OUTCOME_REVIEW_REQUIRED)
        self.assertIn("static_analysis", res_ns["completeness"]["not_scanned_modules"])
        self.assertIn("static_analysis", res_ns["availability"]["unavailable_tools"])
        # Placeholder NOT SCANNED finding is not double-counted as a security finding.
        self.assertEqual(res_ns["finding_summaries"]["total"], 0)

    def test_partial_coverage_and_partial_ai_bom_are_never_approved(self):
        scans = _clean_scans()
        scans["secret_analysis"]["status"] = "WARNING"
        scans["secret_analysis"]["findings"] = [
            {"title": "Secret scan coverage is partial", "category": "Scanner Coverage", "severity_code": "LOW"}
        ]
        scans["secret_analysis"]["raw_details"]["skipped_large_files"] = 2
        scans["sbom"]["raw_details"]["completeness"] = "partial"

        result = evaluate_assessment_governance(scans)
        self.assertEqual(result["decision"], OUTCOME_REVIEW_REQUIRED)
        self.assertFalse(result["completeness"]["is_complete"])
        self.assertEqual(result["completeness"]["status"], "PARTIAL")
        self.assertIn("secret_analysis", result["completeness"]["partial_modules"])
        self.assertIn("sbom", result["completeness"]["partial_modules"])
        self.assertEqual(result["finding_summaries"]["coverage_notices"], 1)

    def test_empty_required_modules_override_cannot_auto_approve(self):
        result = evaluate_assessment_governance(_clean_bundle(), policy_config={"required_modules": []})
        self.assertEqual(result["decision"], OUTCOME_REVIEW_REQUIRED)
        self.assertFalse(result["completeness"]["is_complete"])
        self.assertTrue(any(r["rule_id"] == "GOV-COMP-NO-MODULES" for r in result["reasons"]))

    def test_incomplete_artifact_lifecycle_status_requires_review(self):
        bundle = _clean_bundle()
        bundle["artifact"]["status"] = "SCANNING"
        result = evaluate_assessment_governance(bundle)
        self.assertEqual(result["decision"], OUTCOME_REVIEW_REQUIRED)
        self.assertFalse(result["completeness"]["is_complete"])
        self.assertTrue(any(r["rule_id"] == "GOV-ASSESSMENT-STATUS" for r in result["reasons"]))

    def test_invalid_or_empty_inputs_return_review_required(self):
        for bad_input in (None, {}, "invalid", {"scans": "not-a-dict"}):
            result = evaluate_assessment_governance(bad_input)
            self.assertEqual(result["decision"], OUTCOME_REVIEW_REQUIRED)
            self.assertEqual(result["availability"]["status"], "UNAVAILABLE")
            self.assertFalse(result["completeness"]["is_complete"])
            self.assertEqual(result["policy_version"], POLICY_VERSION)

    def test_malformed_module_and_finding_entries_are_handled_safely(self):
        scans = _clean_scans()
        scans["configuration_analysis"] = "corrupted"
        scans["static_analysis"]["findings"] = ["not-a-dict"]
        result = evaluate_assessment_governance(scans)
        self.assertEqual(result["decision"], OUTCOME_REVIEW_REQUIRED)
        self.assertIn("configuration_analysis", result["availability"]["invalid_modules"])

    def test_warning_without_findings_requires_review(self):
        scans = _clean_scans()
        scans["configuration_analysis"]["status"] = "WARNING"
        result = evaluate_assessment_governance(scans)
        self.assertEqual(result["decision"], OUTCOME_REVIEW_REQUIRED)
        self.assertTrue(any(r["rule_id"] == "GOV-MOD-WARNING" for r in result["reasons"]))

    def test_provenance_states(self):
        unverified = _clean_scans()
        unverified["provenance"]["status"] = "WARNING"
        unverified["provenance"]["raw_details"]["provenance_verified"] = False
        res_unverified = evaluate_assessment_governance(unverified)
        self.assertEqual(res_unverified["decision"], OUTCOME_REVIEW_REQUIRED)
        self.assertEqual(res_unverified["provenance_status"]["status"], "UNVERIFIED")

        failed = _clean_scans()
        failed["provenance"]["status"] = "FAIL"
        failed["provenance"]["raw_details"]["provenance_verified"] = False
        res_failed = evaluate_assessment_governance(failed)
        self.assertEqual(res_failed["decision"], OUTCOME_REJECTED)
        self.assertEqual(res_failed["provenance_status"]["status"], "FAILED")

    def test_integrity_states(self):
        changed = _clean_scans()
        changed["integrity"]["status"] = "WARNING"
        changed["integrity"]["raw_details"]["verification"] = {"verified": False}
        res_changed = evaluate_assessment_governance(changed)
        self.assertEqual(res_changed["decision"], OUTCOME_REVIEW_REQUIRED)
        self.assertEqual(res_changed["integrity_status"]["status"], "CHANGED")

        inconclusive = _clean_scans()
        inconclusive["integrity"]["status"] = "WARNING"
        inconclusive["integrity"]["raw_details"]["verification_status"] = "INCONCLUSIVE"
        inconclusive["integrity"]["raw_details"]["partial"] = True
        res_inc = evaluate_assessment_governance(inconclusive)
        self.assertEqual(res_inc["decision"], OUTCOME_REVIEW_REQUIRED)
        self.assertEqual(res_inc["integrity_status"]["status"], "INCONCLUSIVE")

        failed = _clean_scans()
        failed["integrity"]["status"] = "FAIL"
        res_failed = evaluate_assessment_governance(failed)
        self.assertEqual(res_failed["decision"], OUTCOME_REJECTED)
        self.assertEqual(res_failed["integrity_status"]["status"], "FAILED")

        verified = _clean_scans()
        verified["integrity"]["raw_details"]["verification"] = {"verified": True}
        res_verified = evaluate_assessment_governance(verified)
        self.assertEqual(res_verified["decision"], OUTCOME_APPROVED)
        self.assertEqual(res_verified["integrity_status"]["status"], "VERIFIED")

    def test_serialization_malicious_vs_unsafe_format(self):
        unsafe = _clean_scans()
        unsafe["serialization_analysis"]["status"] = "WARNING"
        unsafe["serialization_analysis"]["raw_details"]["unsafe_format_detected"] = True
        res_review = evaluate_assessment_governance(unsafe)
        self.assertEqual(res_review["decision"], OUTCOME_REVIEW_REQUIRED)

        res_reject_override = evaluate_assessment_governance(
            unsafe, policy_config={"unsafe_serialization_action": "REJECTED"}
        )
        self.assertEqual(res_reject_override["decision"], OUTCOME_REJECTED)

        malicious = _clean_scans()
        malicious["serialization_analysis"]["status"] = "FAIL"
        malicious["serialization_analysis"]["raw_details"]["malicious_detected"] = True
        res_mal = evaluate_assessment_governance(malicious)
        self.assertEqual(res_mal["decision"], OUTCOME_REJECTED)
        self.assertEqual(res_mal["risk_classification"], "CRITICAL")

    def test_rejection_takes_precedence_over_incomplete_review(self):
        scans = _clean_scans()
        del scans["sbom"]
        scans["integrity"]["status"] = "FAIL"
        result = evaluate_assessment_governance(scans)
        self.assertEqual(result["decision"], OUTCOME_REJECTED)
        self.assertFalse(result["completeness"]["is_complete"])

    def test_determinism_and_no_input_or_default_mutation(self):
        bundle = _clean_bundle()
        bundle["scans"]["dependency_analysis"]["findings"] = [
            {"title": "Unpinned req", "severity_code": "LOW"},
            {"title": "pkg==1.0 — CVE-1", "vuln_id": "CVE-1", "severity_code": "MEDIUM"},
        ]
        before = deepcopy(bundle)
        default_before = get_default_policy_config()

        first = evaluate_assessment_governance(bundle)
        second = evaluate_assessment_governance(bundle)

        self.assertEqual(json.dumps(first, sort_keys=True), json.dumps(second, sort_keys=True))
        self.assertEqual(bundle, before)
        self.assertEqual(get_default_policy_config(), default_before)

    def test_integration_with_isolated_sqlite_assessment_bundle(self):
        with tempfile.TemporaryDirectory(prefix="modeltrust-gov-") as tmp:
            db_path = Path(tmp) / "gov.sqlite"
            artifact_db.init_db(db_path)
            artifact_id = artifact_db.create_artifact_record(
                "MT-GOV-INT-1",
                "https://github.com/acme/demo",
                "github",
                "acme",
                "demo",
                db_path=db_path,
            )
            scans = _clean_scans()
            for mod_name in DEFAULT_REQUIRED_MODULES:
                res = scans[mod_name]
                artifact_db.save_scan_result(
                    artifact_id=artifact_id,
                    module_name=mod_name,
                    status=res["status"],
                    severity=res["severity"],
                    summary=res["summary"],
                    findings=res["findings"],
                    raw_details=res["raw_details"],
                    tool_available=res["tool_available"],
                    db_path=db_path,
                )
            artifact_db.update_artifact_record(artifact_id, {"status": "COMPLETED"}, db_path=db_path)
            bundle = artifact_db.get_assessment_full(artifact_id, db_path=db_path)
            decision = evaluate_assessment_bundle(bundle)
            self.assertEqual(decision["decision"], OUTCOME_APPROVED)
            self.assertEqual(decision["assessment_id"], "MT-GOV-INT-1")
            self.assertEqual(decision["availability"]["input_format"], "assessment_bundle")

    def test_fail_or_warning_with_only_informational_finding_requires_review(self):
        fail_scans = _clean_scans()
        fail_scans["static_analysis"]["status"] = "FAIL"
        fail_scans["static_analysis"]["severity"] = "HIGH"
        fail_scans["static_analysis"]["findings"] = [{"title": "Note", "severity": "INFORMATIONAL"}]
        fail_res = evaluate_assessment_governance(fail_scans)
        self.assertEqual(fail_res["decision"], OUTCOME_REVIEW_REQUIRED)
        self.assertTrue(any(r["rule_id"] == "GOV-MOD-FAIL" for r in fail_res["reasons"]))

        warn_scans = _clean_scans()
        warn_scans["configuration_analysis"]["status"] = "WARNING"
        warn_scans["configuration_analysis"]["findings"] = [{"title": "Note", "severity": "INFORMATIONAL"}]
        warn_res = evaluate_assessment_governance(warn_scans)
        self.assertEqual(warn_res["decision"], OUTCOME_REVIEW_REQUIRED)
        self.assertTrue(any(r["rule_id"] == "GOV-MOD-WARNING" for r in warn_res["reasons"]))

    def test_confirmed_finding_mentioning_scan_coverage_is_still_rejected(self):
        scans = _clean_scans()
        scans["static_analysis"]["status"] = "FAIL"
        scans["static_analysis"]["findings"] = [
            {
                "title": "Bypass scan coverage gate in loader",
                "severity_code": "CRITICAL",
                "confirmed": True,
            }
        ]
        result = evaluate_assessment_governance(scans)
        self.assertEqual(result["decision"], OUTCOME_REJECTED)
        self.assertEqual(result["finding_summaries"]["coverage_notices"], 0)
        self.assertEqual(result["finding_summaries"]["confirmed_high_or_critical"], 1)

    def test_partial_ai_bom_cannot_be_approved_even_with_override(self):
        scans = _clean_scans()
        scans["sbom"]["raw_details"]["completeness"] = "partial"
        result = evaluate_assessment_governance(scans, policy_config={"review_on_sbom_partial": False})
        self.assertEqual(result["decision"], OUTCOME_REVIEW_REQUIRED)
        self.assertFalse(result["completeness"]["is_complete"])
        self.assertEqual(result["completeness"]["status"], "PARTIAL")

    def test_integrity_pass_without_hash_or_with_bool_file_count(self):
        no_hash = _clean_scans()
        no_hash["integrity"]["raw_details"] = {}
        res_no_hash = evaluate_assessment_governance(no_hash)
        self.assertEqual(res_no_hash["decision"], OUTCOME_REVIEW_REQUIRED)
        self.assertEqual(res_no_hash["integrity_status"]["status"], "INCONCLUSIVE")

        bool_count = _clean_scans()
        bool_count["integrity"]["raw_details"]["file_count"] = False
        res_bool = evaluate_assessment_governance(bool_count)
        self.assertEqual(res_bool["decision"], OUTCOME_APPROVED)
        self.assertEqual(res_bool["integrity_status"]["status"], "BASELINE_GENERATED")

    def test_provenance_warning_with_verified_true_is_consistent(self):
        scans = _clean_scans()
        scans["provenance"]["status"] = "WARNING"
        scans["provenance"]["raw_details"]["provenance_verified"] = True
        scans["provenance"]["findings"] = [{"title": "No signed commits", "severity": "LOW"}]
        result = evaluate_assessment_governance(scans)
        self.assertEqual(result["decision"], OUTCOME_REVIEW_REQUIRED)
        self.assertEqual(result["provenance_status"]["status"], "WARNING")
        self.assertTrue(result["provenance_status"]["provenance_verified"])
        self.assertTrue(any(r["rule_id"] == "GOV-PROV-WARNING" for r in result["reasons"]))

    def test_missing_artifact_status_in_bundle_requires_review(self):
        bundle = _clean_bundle()
        del bundle["artifact"]["status"]
        result = evaluate_assessment_governance(bundle)
        self.assertEqual(result["decision"], OUTCOME_REVIEW_REQUIRED)
        self.assertFalse(result["completeness"]["is_complete"])
        self.assertTrue(any(r["rule_id"] == "GOV-ASSESSMENT-STATUS" for r in result["reasons"]))

    def test_policy_config_normalizes_severity_aliases(self):
        scans = _clean_scans()
        scans["dependency_analysis"]["status"] = "WARNING"
        scans["dependency_analysis"]["findings"] = [
            {"title": "pkg CVE", "vuln_id": "CVE-1", "severity_code": "MEDIUM"}
        ]
        result = evaluate_assessment_governance(
            scans, policy_config={"reject_on_confirmed_severities": ["MODERATE"]}
        )
        self.assertEqual(result["decision"], OUTCOME_REJECTED)
        self.assertIn("MEDIUM", result["policy_snapshot"]["reject_on_confirmed_severities"])


if __name__ == "__main__":
    unittest.main()
