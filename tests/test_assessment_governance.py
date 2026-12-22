"""Feature 7A unit tests for the standalone Assessment Governance Engine.

All inputs are synthetic and isolated; no databases, networks, or scanners are used.
"""
from copy import deepcopy
import importlib.util
import json
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

import config as root_config
import database.db as artifact_db
from modules.integrity.hash_generator import generate_integrity_report
from modules.provenance.provenance_analyzer import analyze_provenance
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


class RealModuleGovernanceIntegrationTests(unittest.TestCase):
    """Verify governance interprets actual outputs of analyze_provenance and generate_integrity_report."""

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="modeltrust-gov-real-")
        self.repo = Path(self.temp.name) / "repo"
        self.repo.mkdir()
        (self.repo / "README.md").write_text("Synthetic test repository\n", encoding="utf-8")
        (self.repo / "weights.safetensors").write_bytes(b"synthetic-weights-v1")

    def tearDown(self):
        self.temp.cleanup()

    @staticmethod
    def _clean_github_metadata() -> dict:
        return {
            "platform": "github",
            "full_name": "acme/safe-model",
            "owner": "acme",
            "owner_type": "Organization",
            "owner_profile": {"is_verified": True},
            "created_at": "2025-01-01T00:00:00Z",
            "updated_at": "2026-01-01T00:00:00Z",
            "description": "Synthetic clean model repository",
            "releases": [{"tag_name": "v1.0.0"}],
            "license": {"name": "MIT"},
            "commits": [{"sha": "abc123def456", "verified_signature": True}],
            "archived": False,
            "disabled": False,
            "is_fork": False,
        }

    def test_real_provenance_outputs_map_accurately(self):
        # 1. Clean verified org metadata -> PASS (independently_verified remains False)
        scans = _clean_scans()
        scans["provenance"] = analyze_provenance(self._clean_github_metadata(), "2026-01-02T00:00:00Z")
        res_clean = evaluate_assessment_governance(scans)
        self.assertEqual(res_clean["decision"], OUTCOME_APPROVED)
        self.assertEqual(res_clean["provenance_status"]["status"], "PASS")
        self.assertFalse(res_clean["provenance_status"]["independently_verified"])

        # 2. Missing metadata -> NOT SCANNED / UNAVAILABLE -> REVIEW_REQUIRED
        scans_missing = _clean_scans()
        scans_missing["provenance"] = analyze_provenance(None, "2026-01-02T00:00:00Z")
        res_missing = evaluate_assessment_governance(scans_missing)
        self.assertEqual(res_missing["decision"], OUTCOME_REVIEW_REQUIRED)
        self.assertEqual(res_missing["provenance_status"]["status"], "UNAVAILABLE")
        self.assertFalse(res_missing["completeness"]["is_complete"])

        # 3. Minor metadata warning with core metadata intact -> WARNING (not UNVERIFIED)
        warn_meta = self._clean_github_metadata()
        warn_meta["commits"] = [{"sha": "abc123def456", "verified_signature": False}]
        scans_warn = _clean_scans()
        scans_warn["provenance"] = analyze_provenance(warn_meta, "2026-01-02T00:00:00Z")
        self.assertEqual(scans_warn["provenance"]["status"], "WARNING")
        self.assertTrue(scans_warn["provenance"]["verified"])
        res_warn = evaluate_assessment_governance(scans_warn)
        self.assertEqual(res_warn["decision"], OUTCOME_REVIEW_REQUIRED)
        self.assertEqual(res_warn["provenance_status"]["status"], "WARNING")
        self.assertTrue(res_warn["provenance_status"]["provenance_verified"])

        # 4. Disabled repository -> FAIL -> REJECTED
        disabled_meta = self._clean_github_metadata()
        disabled_meta["disabled"] = True
        scans_fail = _clean_scans()
        scans_fail["provenance"] = analyze_provenance(disabled_meta, "2026-01-02T00:00:00Z")
        res_fail = evaluate_assessment_governance(scans_fail)
        self.assertEqual(res_fail["decision"], OUTCOME_REJECTED)
        self.assertEqual(res_fail["provenance_status"]["status"], "FAILED")

    def test_real_integrity_outputs_map_accurately(self):
        # 1. First-time complete baseline -> BASELINE_GENERATED -> APPROVED
        baseline = generate_integrity_report(self.repo)
        scans_base = _clean_scans()
        scans_base["integrity"] = baseline
        res_base = evaluate_assessment_governance(scans_base)
        self.assertEqual(res_base["decision"], OUTCOME_APPROVED)
        self.assertEqual(res_base["integrity_status"]["status"], "BASELINE_GENERATED")
        self.assertTrue(res_base["integrity_status"]["composite_hash_present"])

        expected_composite = baseline["raw_details"]["composite_hash"]
        expected_files = baseline["raw_details"]["file_hashes"]

        # 2. Matching comparison against current hash_generator.py output
        # Note: hash_generator.py (lines 198-278) currently falls through on a
        # matching comparison without setting raw_details['verified']=True or
        # raw_details['verification'], so governance honestly reports
        # BASELINE_GENERATED rather than claiming baseline verification.
        scans_match = _clean_scans()
        scans_match["integrity"] = generate_integrity_report(
            self.repo,
            expected_composite_hash=expected_composite,
            expected_file_hashes=expected_files,
        )
        res_match = evaluate_assessment_governance(scans_match)
        self.assertEqual(res_match["decision"], OUTCOME_APPROVED)
        self.assertEqual(res_match["integrity_status"]["status"], "BASELINE_GENERATED")
        self.assertTrue(res_match["integrity_status"]["composite_hash_present"])

        # 3. Partial download -> INCONCLUSIVE -> REVIEW_REQUIRED
        scans_partial = _clean_scans()
        scans_partial["integrity"] = generate_integrity_report(self.repo, partial_download=True)
        res_partial = evaluate_assessment_governance(scans_partial)
        self.assertEqual(res_partial["decision"], OUTCOME_REVIEW_REQUIRED)
        self.assertEqual(res_partial["integrity_status"]["status"], "INCONCLUSIVE")
        self.assertFalse(res_partial["completeness"]["is_complete"])

        # 4. Empty snapshot -> INCONCLUSIVE -> REVIEW_REQUIRED
        empty_repo = Path(self.temp.name) / "empty"
        empty_repo.mkdir()
        scans_empty = _clean_scans()
        scans_empty["integrity"] = generate_integrity_report(empty_repo)
        res_empty = evaluate_assessment_governance(scans_empty)
        self.assertEqual(res_empty["decision"], OUTCOME_REVIEW_REQUIRED)
        self.assertEqual(res_empty["integrity_status"]["status"], "INCONCLUSIVE")

        # 5. Modified file vs baseline -> CHANGED -> REVIEW_REQUIRED
        (self.repo / "weights.safetensors").write_bytes(b"synthetic-weights-v2-modified")
        scans_changed = _clean_scans()
        scans_changed["integrity"] = generate_integrity_report(
            self.repo,
            expected_composite_hash=expected_composite,
            expected_file_hashes=expected_files,
        )
        res_changed = evaluate_assessment_governance(scans_changed)
        self.assertEqual(res_changed["decision"], OUTCOME_REVIEW_REQUIRED)
        self.assertEqual(res_changed["integrity_status"]["status"], "CHANGED")


class IsolatedAssessmentApiAuthorizationTests(unittest.TestCase):
    """Test app.py::api_assessment_detail authorization without requiring optional SQLAlchemy deps."""

    @staticmethod
    def _load_app_with_auth_stubs():
        captured_roles: dict[str, tuple[str, ...]] = {}

        def _fake_roles_required(*roles):
            def _decorator(fn):
                captured_roles[fn.__name__] = roles
                return fn
            return _decorator

        fake_flask_login = types.ModuleType("flask_login")
        fake_flask_login.current_user = types.SimpleNamespace(id=1, has_role=lambda _r: True)

        fake_flask_wtf = types.ModuleType("flask_wtf")
        fake_flask_wtf_csrf = types.ModuleType("flask_wtf.csrf")
        fake_flask_wtf_csrf.generate_csrf = lambda: "stub-csrf"

        fake_sqlalchemy = types.ModuleType("sqlalchemy")
        fake_sqlalchemy.func = MagicMock()

        fake_app_pkg = types.ModuleType("app")
        fake_app_pkg.__path__ = []
        fake_app_config = types.ModuleType("app.config")
        fake_app_config.config = {"default": object, "development": object}

        fake_ext = types.ModuleType("app.extensions")
        fake_ext.db = MagicMock()
        fake_ext.login_manager = MagicMock()
        fake_ext.migrate = MagicMock()
        fake_ext.csrf = MagicMock()

        fake_auth = types.ModuleType("app.auth")
        from flask import Blueprint
        fake_auth.auth_bp = Blueprint("auth_stub", __name__)
        fake_auth_perms = types.ModuleType("app.auth.permissions")
        fake_auth_perms.roles_required = _fake_roles_required

        fake_admin = types.ModuleType("app.admin")
        fake_admin.admin_bp = Blueprint("admin_stub", __name__)
        fake_admin_audit = types.ModuleType("app.admin.audit")
        fake_admin_audit.record_security_event = MagicMock()

        fake_models = types.ModuleType("app.models")
        fake_models.User = MagicMock()
        fake_models.ReportPermission = MagicMock()

        fake_reports = types.ModuleType("app.reports")
        fake_reports.__path__ = []
        fake_reports_auth = types.ModuleType("app.reports.authorization")
        fake_reports_auth.can_view_detailed_findings = MagicMock(return_value=True)
        fake_reports_auth.grant_report_access = MagicMock()
        fake_reports_auth.require_artifact_access = MagicMock(return_value=True)
        fake_reports_auth.revoke_report_access = MagicMock()
        fake_reports_auth.visible_artifact_ids = MagicMock(return_value=[])
        fake_reports_auth.write_report_audit = MagicMock()

        stubs = {
            "flask_login": fake_flask_login,
            "flask_wtf": fake_flask_wtf,
            "flask_wtf.csrf": fake_flask_wtf_csrf,
            "sqlalchemy": fake_sqlalchemy,
            "app": fake_app_pkg,
            "app.config": fake_app_config,
            "app.extensions": fake_ext,
            "app.auth": fake_auth,
            "app.auth.permissions": fake_auth_perms,
            "app.admin": fake_admin,
            "app.admin.audit": fake_admin_audit,
            "app.models": fake_models,
            "app.reports": fake_reports,
            "app.reports.authorization": fake_reports_auth,
        }

        app_path = Path(__file__).resolve().parents[1] / "app.py"
        spec = importlib.util.spec_from_file_location("modeltrust_isolated_api_test_app", app_path)
        module = importlib.util.module_from_spec(spec)
        with (
            patch.dict(sys.modules, stubs),
            patch.object(root_config.Config, "ensure_directories"),
            patch.object(artifact_db, "init_db"),
            patch("modules.certification.certificate_manager.ensure_org_keypair"),
        ):
            spec.loader.exec_module(module)
        return module, captured_roles

    def test_authorized_and_unauthorized_assessment_api_access(self):
        module, captured_roles = self._load_app_with_auth_stubs()
        module.app.config.update(TESTING=True)
        client = module.app.test_client()

        self.assertEqual(
            captured_roles.get("api_assessment_detail"),
            ("developer", "authorized_user", "administrator"),
        )

        # Authorized request preserves legacy policy_decision and attaches governance_decision
        bundle = {
            "artifact": {"id": 42, "assessment_id": "MT-API-42", "status": "COMPLETED"},
            "scans": _clean_scans(),
            "policy_decision": {"decision": "APPROVE", "risk_classification": "LOW"},
        }
        with (
            patch.object(module, "require_artifact_access", return_value=True) as require_access,
            patch.object(module, "get_assessment_full", return_value=bundle) as get_bundle,
        ):
            resp = client.get("/api/assessments/42")
            self.assertEqual(resp.status_code, 200)
            payload = resp.get_json()
            require_access.assert_called_once_with(42, "analysis_view")
            get_bundle.assert_called_once_with(42)
            # Legacy decision preserved separately, not overwritten or merged
            self.assertEqual(payload["policy_decision"], {"decision": "APPROVE", "risk_classification": "LOW"})
            self.assertEqual(payload["governance_decision"]["decision"], OUTCOME_APPROVED)
            self.assertEqual(payload["governance_decision"]["policy_version"], POLICY_VERSION)

        # Unauthorized request returns 404 without calling retrieval or governance evaluation
        with (
            patch.object(module, "require_artifact_access", return_value=False) as require_access,
            patch.object(module, "get_assessment_full") as get_bundle,
            patch.object(module, "evaluate_assessment_governance") as eval_gov,
        ):
            denied = client.get("/api/assessments/42")
            self.assertEqual(denied.status_code, 404)
            self.assertEqual(denied.get_json(), {"error": "Assessment not found"})
            require_access.assert_called_once_with(42, "analysis_view")
            get_bundle.assert_not_called()
            eval_gov.assert_not_called()


if __name__ == "__main__":
    unittest.main()
