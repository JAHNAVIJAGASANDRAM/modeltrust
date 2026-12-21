# ModelTrust Assessment Governance Policy (Feature 7A)

**Policy Version:** `1.0.0`
**Module:** `modules/policy_engine/assessment_governance.py`

## Overview

The Assessment Governance Engine is a standalone, deterministic policy evaluator that classifies supplied ModelTrust assessment records into three outcomes:

| Outcome | Meaning |
| --- | --- |
| `APPROVED` | All required modules executed completely, required information is available, provenance and integrity meet policy, and no blocking or review findings exist. |
| `REVIEW_REQUIRED` | Human review is required due to heuristic high/critical findings, medium/low/unknown findings, incomplete or partial scans, unavailable information/tools, unverified provenance, changed or inconclusive integrity, or unsafe non-malicious serialization formats (default). |
| `REJECTED` | A hard policy gate failed (confirmed `CRITICAL`/`HIGH` finding, malicious serialization payload, failed integrity verification, or failed provenance check). |

The engine performs **no** scanning, **no** code execution, **no** database writes, **no** network requests, and **no** filesystem I/O. Given identical input and policy configuration, it always produces the exact same structured decision.

## Decision Precedence

1. If any rule produces `REJECTED`, the final decision is **`REJECTED`**.
2. Otherwise, if any rule produces `REVIEW_REQUIRED`, or completeness is not `COMPLETE`, or availability is not `AVAILABLE`, the final decision is **`REVIEW_REQUIRED`**.
3. Otherwise, the final decision is **`APPROVED`**.

> **Hard Invariant:** Incomplete assessments can **never** be automatically `APPROVED`, regardless of policy overrides.

## Supported Input Formats

`evaluate_assessment_governance(assessment_record, policy_config=None)` accepts:

1. **Full ModelTrust assessment bundle** (as returned by `database.db.get_assessment_full()` or `/api/assessments/<id>`):
   ```json
   {
     "artifact": { "assessment_id": "MT-...", "status": "COMPLETED" },
     "scans": { "provenance": { ... }, "static_analysis": { ... } }
   }
   ```
2. **Direct scan-results mapping**:
   ```json
   {
     "provenance": { "status": "PASS", "findings": [], "raw_details": {} },
     "static_analysis": { "status": "PASS", "findings": [], "raw_details": {} }
   }
   ```

Invalid, empty, or non-mapping inputs never crash or auto-approve; they return `REVIEW_REQUIRED` with `availability.status = "UNAVAILABLE"`.

## Evaluation Dimensions & Rule Catalog

### 1. Severity Normalization

Finding severities are read from `severity_code` (preferred) or `severity`, normalized to:
`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFORMATIONAL`, or `UNKNOWN`.
Aliases `MODERATE -> MEDIUM`, `INFO -> INFORMATIONAL`, and `NONE -> INFORMATIONAL` are supported.

### 2. Confirmed vs Heuristic Classification

Every finding is classified deterministically as `confirmed` or `heuristic`:

- **Explicit overrides (highest precedence):**
  - `confirmed: true` -> `confirmed`; `confirmed: false` -> `heuristic`.
  - `confidence_type`, `classification`, `finding_type`, or `evidence_type` in `{confirmed, verified, deterministic, exact_match}` -> `confirmed`; in `{heuristic, potential, suspected, unverified, informational, advisory, coverage}` -> `heuristic`.
- **Module-level defaults:**
  - `dependency_analysis`: findings with `vuln_id` (exact pinned pip-audit / OSV match) -> `confirmed`; unpinned/advisory warnings -> `heuristic`.
  - `serialization_analysis`: `malicious: true` or malicious payload title -> `confirmed`; unsafe format, unscanned pickle, executable/AST loader patterns -> `heuristic`.
  - `static_analysis`: Bandit `confidence == "HIGH"` -> `confirmed`; lower/missing confidence -> `heuristic`.
  - `secret_analysis`: `category == "Exposed Secret"` with `CRITICAL`/`HIGH` severity (unless confidence is `LOW`/`MEDIUM`) -> `confirmed`; coverage notices and low-confidence matches -> `heuristic`.
  - `configuration_analysis`: regex pattern findings -> `heuristic`.
  - `integrity`: `CRITICAL`/`HIGH` mismatch/tampering findings -> `confirmed`; other warnings -> `heuristic`.
  - `provenance`: `CRITICAL`/`HIGH` missing ownership or disabled repository -> `confirmed`; other metadata warnings -> `heuristic`.
  - `sbom`: schema validation failures -> `confirmed`; coverage notes -> `heuristic`.

Scanner coverage notices (`category == "Scanner Coverage"` or titles ending in `"coverage is partial"`, never findings explicitly marked confirmed) are tracked under completeness rather than rejected as security findings.

| Rule ID | Condition | Outcome |
| --- | --- | --- |
| `GOV-CONF-SEV-REJECT` | Confirmed finding severity in `reject_on_confirmed_severities` (default: `CRITICAL`, `HIGH`) | `REJECTED` |
| `GOV-CONF-SEV-REVIEW` | Confirmed finding severity in `review_on_confirmed_severities` (default: `MEDIUM`, `LOW`) | `REVIEW_REQUIRED` |
| `GOV-HEUR-SEV-REJECT` | Heuristic finding severity in `reject_on_heuristic_severities` (default: none) | `REJECTED` |
| `GOV-HEUR-SEV-REVIEW` | Heuristic finding severity in `review_on_heuristic_severities` (default: `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`) | `REVIEW_REQUIRED` |
| `GOV-SEV-UNKNOWN` | Finding with unrecognized severity | `REVIEW_REQUIRED` |
| `GOV-MOD-FAIL` | Module reports `FAIL` with no actionable findings | `REVIEW_REQUIRED` |
| `GOV-MOD-WARNING` | Module reports `WARNING` with no actionable findings or partial indicators | `REVIEW_REQUIRED` |

`INFORMATIONAL` findings are included in `finding_summaries` but do not block `APPROVED`.

### 3. Assessment Completeness

Required modules (default, matching `Config.POLICY_RULES["mandatory_checks"]`):

- `provenance`
- `static_analysis`
- `dependency_analysis`
- `serialization_analysis`
- `secret_analysis`
- `configuration_analysis`
- `integrity`
- `sbom` (excluded only if `require_sbom: false`)

| Rule ID | Condition | Outcome |
| --- | --- | --- |
| `GOV-ASSESSMENT-STATUS` | Bundle `artifact.status` is missing or not `COMPLETED` | `REVIEW_REQUIRED` |
| `GOV-COMP-MISSING` | Required module absent or `None` | `REVIEW_REQUIRED` |
| `GOV-COMP-NOT-SCANNED` | Required module status is `NOT SCANNED` | `REVIEW_REQUIRED` |
| `GOV-COMP-PARTIAL` | Module reports partial coverage, skipped files, unscanned pickle files, parse errors, `INCONCLUSIVE` integrity, unavailable OSV data, invalid/missing SBOM, or partial AI-BOM | `REVIEW_REQUIRED` |
| `GOV-COMP-NO-MODULES` | Policy configured with zero required modules | `REVIEW_REQUIRED` |

### 4. Availability of Assessment Information

| Rule ID | Condition | Outcome |
| --- | --- | --- |
| `GOV-INPUT-INVALID` | Record is not a dict, is empty, or bundle `scans` is not a dict | `REVIEW_REQUIRED` |
| `GOV-AVAIL-INVALID` | Module result is not a dict | `REVIEW_REQUIRED` |
| `GOV-AVAIL-STATUS` | Module status is missing or not in `{PASS, WARNING, FAIL, NOT SCANNED}` | `REVIEW_REQUIRED` |
| `GOV-AVAIL-TOOL` | Module reports `tool_available: false` | `REVIEW_REQUIRED` |
| `GOV-AVAIL-FINDINGS` | Module `findings` field is not a list | `REVIEW_REQUIRED` |
| `GOV-AVAIL-FINDING-ITEM` | Finding entry is not a dict | `REVIEW_REQUIRED` |

### 5. Provenance, Integrity, and Serialization Status

| Rule ID | Condition | Outcome |
| --- | --- | --- |
| `GOV-SER-MALICIOUS` | `serialization_analysis.raw_details.malicious_detected` is `true` | `REJECTED` |
| `GOV-SER-UNSAFE-FORMAT` | `unsafe_format_detected` is `true` without malicious payload | `REVIEW_REQUIRED` (or `REJECTED` if `unsafe_serialization_action="REJECTED"`) |
| `GOV-PROV-FAIL` | Provenance module status is `FAIL` | `REJECTED` |
| `GOV-PROV-UNAVAILABLE` | Provenance missing, `NOT SCANNED`, or `metadata_retrieved: false` | `REVIEW_REQUIRED` |
| `GOV-PROV-UNVERIFIED` | Provenance unverified (`provenance_verified: false`) | `REVIEW_REQUIRED` |
| `GOV-PROV-WARNING` | Provenance reported `WARNING` with `provenance_verified: true` | `REVIEW_REQUIRED` |
| `GOV-INT-FAIL` | Integrity status is `FAIL` or tampering confirmed | `REJECTED` |
| `GOV-INT-INCONCLUSIVE` | Integrity snapshot partial, inconclusive, missing composite hash without baseline verification, or zero files hashed | `REVIEW_REQUIRED` |
| `GOV-INT-CHANGED` | Integrity comparison detected changes from prior baseline | `REVIEW_REQUIRED` |

Platform-reported provenance checks that pass are reported as `provenance_status.status = "PASS"` with `independently_verified` preserved honestly (`false` unless explicitly attested). A complete first-time SHA-256 baseline with no prior comparison is reported as `integrity_status.status = "BASELINE_GENERATED"` and does not block `APPROVED`.

## Output Schema

Every call returns a JSON-serializable dict with:

- `decision`: `"APPROVED" | "REVIEW_REQUIRED" | "REJECTED"`
- `policy_version`: `"1.0.0"`
- `reasons`: deterministically sorted list of `{rule_id, category, module, outcome, severity, confidence_type, message}`
- `finding_summaries`: `{total, by_severity, by_confidence, by_module, confirmed_high_or_critical, heuristic_high_or_critical, coverage_notices, findings}`
- `completeness`: `{status, is_complete, score, required_modules, completed_modules, partial_modules, missing_modules, not_scanned_modules, issues}`
- `availability`: `{status, input_format, assessment_metadata_available, unavailable_modules, invalid_modules, unavailable_tools, information_gaps}`
- `provenance_status`: `{status, module_status, provenance_verified, independently_verified, metadata_retrieved, unverifiable_fields, notes}`
- `integrity_status`: `{status, module_status, composite_hash_present, partial, comparison_status, notes}`
- `assessment_id`: string or `null`
- `risk_classification`: `"LOW" | "MEDIUM" | "HIGH" | "CRITICAL"`
- `policy_snapshot`: resolved policy config used for the evaluation

## Policy Decision Consistency & Authority

ModelTrust exposes two distinct decision fields on full assessment API responses (`/api/assessments/<int:artifact_id>`):

| Field | Producer | Outcome Labels | Role & Authority |
| --- | --- | --- | --- |
| `policy_decision` | `modules/policy_engine/policy_evaluator.py::evaluate_policy()` (persisted in `policy_decisions`) | `APPROVE`, `REVIEW`, `REJECT` | **Legacy pipeline gate.** Authoritative for existing assessment workflow side effects (certificate issuance, Trusted Registry admission, dashboard aggregates, and existing PDF reports). |
| `governance_decision` | `modules/policy_engine/assessment_governance.py::evaluate_assessment_governance()` | `APPROVED`, `REVIEW_REQUIRED`, `REJECTED` | **Authoritative for assessment governance.** Versioned (`1.0.0`), deterministic classification separating confirmed vs heuristic findings, completeness, availability, provenance, and integrity. |

- **Non-destructive coexistence:** The two fields are kept strictly separate. `governance_decision` never overwrites, mutates, or silently merges into `policy_decision`.
- **Backward compatibility:** Existing callers, database rows, certificates, registry admission, and PDF reports continue to consume `policy_decision` unchanged. Use `to_legacy_policy_decision()` only when explicitly mapping a governance outcome to legacy labels.
- **Expected divergences:**
  - *Bandit `HIGH` severity with `LOW`/`MEDIUM` confidence:* `policy_decision` returns `REJECT`; `governance_decision` classifies it as heuristic and returns `REVIEW_REQUIRED`.
  - *Failed repository acquisition (`artifact.status = "FAILED"`, `scans = {}`):* `policy_decision` returns `REJECT` (`ACQ-ERR`); `governance_decision` reports `INCOMPLETE` and returns `REVIEW_REQUIRED`.
  - *`FAIL`/`WARNING` module with only `INFORMATIONAL` findings, or `PASS` integrity without a composite hash:* `governance_decision` enforces explicit safeguards and returns `REVIEW_REQUIRED`.
  - *Exposed secret regex matches:* Both treat `HIGH`/`CRITICAL` `Exposed Secret` findings as blocking by default; callers can explicitly set `confirmed: false` on a finding for heuristic triage under governance.

## Integration

- Public API is re-exported from `modules/policy_engine/__init__.py` alongside existing `evaluate_policy()`.
- `evaluate_assessment_bundle()` wraps full ModelTrust assessment bundles returned by `database.db.get_assessment_full()`.
- `to_legacy_policy_decision()` maps `APPROVED`/`REVIEW_REQUIRED`/`REJECTED` to `APPROVE`/`REVIEW`/`REJECT`.
- `/api/assessments/<int:artifact_id>` returns the existing assessment bundle (preserving `policy_decision`) with an additional separate `governance_decision` field.
- Authorization (`@roles_required` and `require_artifact_access(artifact_id, "analysis_view")`) executes before both `get_assessment_full()` and `evaluate_assessment_governance()`.
- Existing scanners, `evaluate_policy()`, database schema, certificates, registry admission, and PDF reporting remain unchanged.
