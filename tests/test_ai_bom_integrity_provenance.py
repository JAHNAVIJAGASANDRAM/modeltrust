"""Feature 6 AI-BOM, provenance and integrity tests using isolated temporary files."""
import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from config import Config
import database.db as artifact_db
from modules.integrity.hash_generator import (
    compare_hashes,
    compute_directory_hashes,
    generate_integrity_report,
    verify_artifact_integrity,
)
from modules.provenance.provenance_analyzer import analyze_provenance
from modules.reporting.report_generator import generate_pdf_report
from modules.dependency_analysis.dependency_scanner import discover_dependencies
from modules.sbom.sbom_generator import _component_ref, generate_sbom, validate_cyclonedx_bom


class AIBomIntegrityProvenanceTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="modeltrust-feature6-")
        self.root = Path(self.temp.name)

    def tearDown(self):
        self.temp.cleanup()

    def test_ai_bom_is_valid_and_contains_dependency_model_hash_and_relations(self):
        repo = self.root / "repo"
        repo.mkdir()
        (repo / "requirements.txt").write_text("torch==2.2.0\ntransformers>=4.40\n", encoding="utf-8")
        model_data = b"model fixture bytes"
        (repo / "weights.safetensors").write_bytes(model_data)
        integrity = generate_integrity_report(repo)
        output_dir = self.root / "sbom"
        with patch.object(Config, "SBOM_DIR", output_dir):
            result = generate_sbom(
                repo, "TEST-6", metadata={"platform": "github", "repository_url": "https://github.com/acme/model",
                                           "full_name": "acme/model", "owner": "acme", "sha": "abc123"},
                integrity_result=integrity,
            )
        self.assertEqual(result["status"], "PASS")
        bom_path = output_dir / result["raw_details"]["sbom_filename"]
        bom = json.loads(bom_path.read_text(encoding="utf-8"))
        valid, errors = validate_cyclonedx_bom(bom)
        self.assertTrue(valid, errors)
        self.assertEqual(bom["specVersion"], "1.5")
        self.assertTrue(any(c["name"] == "torch" and c.get("version") == "2.2.0" for c in bom["components"]))
        model = next(c for c in bom["components"] if c["name"] == "weights.safetensors")
        self.assertEqual(model["hashes"][0]["content"], hashlib.sha256(model_data).hexdigest())
        self.assertEqual(result["raw_details"]["relationship_status"], "declared_in_source_not_independently_verified")
        self.assertFalse(any(model["bom-ref"] in rel.get("dependsOn", []) for rel in bom["dependencies"]))
        props = {item["name"]: item["value"] for item in bom["metadata"]["component"]["properties"]}
        self.assertEqual(props["modeltrust:provenance-cryptographically-verified"], "false")
        self.assertEqual(props["modeltrust:ai-bom-completeness"], result["raw_details"]["completeness"])
        self.assertFalse(Path(result["raw_details"].get("sbom_path", "")).is_absolute())
        self.assertIn(result["raw_details"]["completeness"], {"complete", "partial"})

    def test_official_cyclonedx_schema_accepts_valid_and_rejects_invalid_documents(self):
        repo = self.root / "schema-repo"
        repo.mkdir()
        (repo / "requirements.txt").write_text("requests==2.32.0\n", encoding="utf-8")
        with patch.object(Config, "SBOM_DIR", self.root / "schema-sbom"):
            result = generate_sbom(repo, "SCHEMA-1", metadata={
                "repository_url": "https://github.com/acme/model", "default_branch": "main", "platform": "github",
            })
            bom = json.loads((self.root / "schema-sbom" / result["raw_details"]["sbom_filename"]).read_text(encoding="utf-8"))
        valid, errors = validate_cyclonedx_bom(bom)
        self.assertTrue(valid, errors)
        self.assertEqual(result["raw_details"]["validation_mode"], "official CycloneDX 1.5 JSON Schema")
        invalid = dict(bom)
        invalid["notAValidCycloneDXField"] = True
        valid, errors = validate_cyclonedx_bom(invalid)
        self.assertFalse(valid)
        self.assertTrue(errors)

    def test_package_urls_use_supported_ecosystems_and_reject_unsupported_ones(self):
        self.assertEqual(_component_ref("PyPI", "My_Package", "1.2.3"), "pkg:pypi/my-package@1.2.3")
        self.assertEqual(_component_ref("npm", "@scope/pkg", "2.0.0"), "pkg:npm/%40scope/pkg@2.0.0")
        self.assertEqual(_component_ref("conda", "numpy", "1.26.4"), "pkg:conda/numpy@1.26.4")
        self.assertIsNone(_component_ref("cargo", "serde", "1.0.0"))
        conda_repo = self.root / "conda-repo"
        conda_repo.mkdir()
        (conda_repo / "environment.yml").write_text(
            "name: fixture\ndependencies:\n  - conda-forge::numpy=1.26.4\n  - pip:\n      - requests==2.32.0\n", encoding="utf-8",
        )
        packages = discover_dependencies(conda_repo)["dependencies"]
        ecosystems = {(item["name"], item["ecosystem"]) for item in packages}
        self.assertIn(("numpy", "conda"), ecosystems)
        self.assertIn(("requests", "PyPI"), ecosystems)

    def test_lockfile_relationships_are_preserved_without_inventing_missing_edges(self):
        repo = self.root / "graph-repo"
        repo.mkdir()
        (repo / "package-lock.json").write_text(json.dumps({
            "lockfileVersion": 3,
            "packages": {
                "": {"name": "sample", "dependencies": {"alpha": "1.0.0"}},
                "node_modules/alpha": {"version": "1.0.0", "dependencies": {"beta": "^2.0.0"}},
                "node_modules/beta": {"version": "2.1.0"},
            },
        }), encoding="utf-8")
        (repo / "uv.lock").write_text(
            'version = 1\n[[package]]\nname = "parent"\nversion = "1.0.0"\ndependencies = [{ name = "child" }]\n'
            '[[package]]\nname = "child"\nversion = "2.0.0"\n', encoding="utf-8",
        )
        result = discover_dependencies(repo)
        self.assertEqual(result["relationship_status"], "declared_in_source")
        npm_relationships = [edge for edge in result["relationships"] if edge["source"] == "package-lock.json"]
        uv_relationships = [edge for edge in result["relationships"] if edge["source"] == "uv.lock"]
        self.assertEqual(len(npm_relationships), 2)
        self.assertEqual(len(uv_relationships), 1)
        self.assertEqual((uv_relationships[0]["from"]["name"], uv_relationships[0]["to"]["name"]), ("parent", "child"))
        self.assertFalse(any(edge["independently_verified"] for edge in result["relationships"]))
        with patch.object(Config, "SBOM_DIR", self.root / "graph-sbom"):
            bom_result = generate_sbom(repo, "GRAPH-1", metadata={
                "repository_url": "https://github.com/acme/model", "default_branch": "main", "platform": "github",
            })
        bom = json.loads((self.root / "graph-sbom" / bom_result["raw_details"]["sbom_filename"]).read_text(encoding="utf-8"))
        root_ref = bom["metadata"]["component"]["bom-ref"]
        refs = {component["name"]: component["bom-ref"] for component in bom["components"]}
        graph = {item["ref"]: set(item.get("dependsOn") or []) for item in bom["dependencies"]}
        self.assertEqual(graph[root_ref], {refs["alpha"]})
        self.assertEqual(graph[refs["alpha"]], {refs["beta"]})
        self.assertNotIn(refs["beta"], graph[root_ref])
        self.assertEqual(graph[refs["parent"]], {refs["child"]})
        self.assertEqual(bom_result["raw_details"]["relationship_counts"]["inferred"], 0)

    def test_unsupported_ecosystem_is_explicit_without_a_false_purl(self):
        repo = self.root / "unsupported"
        repo.mkdir()
        with patch.object(Config, "SBOM_DIR", self.root / "unsupported-sbom"):
            result = generate_sbom(repo, "UNSUPPORTED-1", metadata={
                "repository_url": "https://github.com/acme/model", "default_branch": "main",
            }, dependency_result={"raw_details": {"dependencies": [
                {"name": "serde", "ecosystem": "cargo", "version": "1.0.0"},
            ]}})
        bom = json.loads((self.root / "unsupported-sbom" / result["raw_details"]["sbom_filename"]).read_text(encoding="utf-8"))
        component = next(item for item in bom["components"] if item["name"] == "serde")
        self.assertNotIn("purl", component)
        self.assertTrue(any(item["name"] == "modeltrust:purl-status" for item in component["properties"]))

    def test_ambiguous_lockfile_relationship_is_not_inferred(self):
        repo = self.root / "ambiguous-graph"
        repo.mkdir()
        (repo / "package-lock.json").write_text(json.dumps({
            "lockfileVersion": 3,
            "packages": {
                "": {"dependencies": {"alpha": "1.0.0"}},
                "node_modules/alpha": {"version": "1.0.0", "dependencies": {"shared": "*"}},
                "node_modules/shared": {"version": "1.0.0"},
                "node_modules/nested/node_modules/shared": {"version": "2.0.0"},
            },
        }), encoding="utf-8")
        discovery = discover_dependencies(repo)
        ambiguous = next(edge for edge in discovery["relationships"] if edge["to"]["name"] == "shared")
        self.assertEqual(ambiguous["mapping_status"], "unresolved_or_ambiguous")
        with patch.object(Config, "SBOM_DIR", self.root / "ambiguous-sbom"):
            result = generate_sbom(repo, "AMBIGUOUS-1", metadata={
                "repository_url": "https://github.com/acme/model", "default_branch": "main",
            })
        bom = json.loads((self.root / "ambiguous-sbom" / result["raw_details"]["sbom_filename"]).read_text(encoding="utf-8"))
        refs = {item["name"]: item["bom-ref"] for item in bom["components"]}
        graph = {item["ref"]: set(item.get("dependsOn") or []) for item in bom["dependencies"]}
        self.assertNotIn(refs["shared"], graph.get(refs["alpha"], set()))
        self.assertEqual(result["raw_details"]["relationship_status"], "partially_mapped")

    def test_missing_metadata_is_marked_partial_not_invented(self):
        repo = self.root / "repo"
        repo.mkdir()
        (repo / "config.py").write_text("x = 1\n", encoding="utf-8")
        with patch.object(Config, "SBOM_DIR", self.root / "sbom"):
            result = generate_sbom(repo, "TEST-MISSING", metadata={
                "remote_files": [{"path": "weights/model.bin", "size": 1024}],
            })
        self.assertTrue(result["raw_details"]["cyclonedx_valid"])
        self.assertEqual(result["raw_details"]["completeness"], "partial")
        self.assertTrue(result["raw_details"]["completeness_reasons"])
        bom = json.loads((self.root / "sbom" / result["raw_details"]["sbom_filename"]).read_text(encoding="utf-8"))
        remote_model = next(c for c in bom["components"] if c["name"] == "model.bin")
        self.assertNotIn("hashes", remote_model)
        self.assertTrue(any(item.get("name") == "modeltrust:content-hash" for item in remote_model["properties"]))

    def test_integrity_computes_hashes_and_classifies_repository_changes(self):
        repo = self.root / "repo"
        repo.mkdir()
        (repo / "changed.txt").write_text("old", encoding="utf-8")
        (repo / "same.txt").write_text("same", encoding="utf-8")
        (repo / "removed.txt").write_text("remove", encoding="utf-8")
        prior = compute_directory_hashes(repo)
        (repo / "changed.txt").write_text("new", encoding="utf-8")
        (repo / "removed.txt").unlink()
        (repo / "added.txt").write_text("added", encoding="utf-8")
        current = compute_directory_hashes(repo)
        comparison = compare_hashes(current, prior["composite_hash"], prior["file_hashes"])
        self.assertEqual(comparison["modified_files"], ["changed.txt"])
        self.assertEqual(comparison["missing_files"], ["removed.txt"])
        self.assertEqual(comparison["added_files"], ["added.txt"])
        self.assertEqual(comparison["unchanged_files"], ["same.txt"])
        report = generate_integrity_report(repo, prior["composite_hash"], prior["file_hashes"])
        self.assertEqual(report["status"], "WARNING")
        self.assertNotEqual(report["status"], "FAIL")

    def test_previous_complete_assessment_manifest_is_retrievable(self):
        db_path = self.root / "assessment.sqlite"
        artifact_db.init_db(db_path)
        artifact_id = artifact_db.create_artifact_record(
            "BASELINE-1", "https://github.com/acme/model", "github", "acme", "model", db_path=db_path,
        )
        artifact_db.update_artifact_record(artifact_id, {"status": "COMPLETED"}, db_path=db_path)
        artifact_db.save_scan_result(
            artifact_id, "integrity", "PASS", "NONE", "manifest", [],
            {"composite_hash": "abc", "file_count": 1, "file_hashes": {"weights.bin": "123"},
             "file_entries": [{"file": "weights.bin", "size_bytes": 4, "sha256": "123"}]},
            db_path=db_path,
        )
        self.assertIsNone(artifact_db.get_latest_integrity_baseline(
            "https://github.com/acme/model", exclude_artifact_id=artifact_id, db_path=db_path,
        ))
        baseline = artifact_db.get_latest_integrity_baseline(
            "https://github.com/acme/model", db_path=db_path,
        )
        self.assertEqual(baseline["assessment_id"], "BASELINE-1")
        self.assertEqual(baseline["file_hashes"], {"weights.bin": "123"})

    def test_inaccessible_or_partial_snapshot_is_explicit_and_not_compared(self):
        repo = self.root / "repo"
        repo.mkdir()
        (repo / "secret.bin").write_bytes(b"private")
        with patch("modules.integrity.hash_generator.compute_file_sha256", side_effect=PermissionError("private path")):
            report = generate_integrity_report(repo, "baseline", {"secret.bin": "0" * 64})
        self.assertEqual(report["status"], "WARNING")
        self.assertTrue(report["raw_details"]["partial"])
        self.assertFalse(report["raw_details"].get("verification"))
        self.assertNotIn(str(repo), json.dumps(report))
        def denied_directory_walk(top, topdown=True, followlinks=False, onerror=None):
            error = PermissionError("private directory")
            error.filename = str(Path(top) / "blocked")
            if onerror:
                onerror(error)
            return iter(())

        with patch("modules.integrity.hash_generator.os.walk", denied_directory_walk):
            directory_report = generate_integrity_report(repo)
        self.assertEqual(directory_report["status"], "WARNING")
        self.assertTrue(directory_report["raw_details"]["partial"])
        self.assertTrue(directory_report["raw_details"]["inaccessible_directories"])
        clean = generate_integrity_report(repo, partial_download=True)
        self.assertEqual(clean["status"], "WARNING")
        self.assertIn("inconclusive", clean["summary"])

    def test_verify_reports_symlinks_as_inconclusive_and_handles_unusual_names(self):
        repo = self.root / "symlink-repo"
        repo.mkdir()
        unusual_name = "space # unicode-ü.bin"
        (repo / unusual_name).write_bytes(b"safe fixture")
        baseline = compute_directory_hashes(repo)
        result = verify_artifact_integrity(repo, baseline["composite_hash"], baseline["file_hashes"])
        self.assertEqual(result["status"], "VERIFIED")
        self.assertEqual(result["unchanged_files"], [unusual_name])
        original_is_symlink = Path.is_symlink

        def mark_symlink(path):
            return path.name == "link.bin" or original_is_symlink(path)

        (repo / "link.bin").write_bytes(b"must not count as complete")
        with patch.object(Path, "is_symlink", mark_symlink):
            incomplete = verify_artifact_integrity(repo, baseline["composite_hash"], baseline["file_hashes"])
        self.assertEqual(incomplete["status"], "INCONCLUSIVE")
        self.assertFalse(incomplete["verified"])

    def test_path_traversal_in_stored_integrity_manifest_is_inconclusive(self):
        repo = self.root / "path-repo"
        repo.mkdir()
        (repo / "model.bin").write_bytes(b"artifact")
        current = compute_directory_hashes(repo)
        result = verify_artifact_integrity(repo, current["composite_hash"], {"../outside.bin": "0" * 64})
        self.assertEqual(result["status"], "INCONCLUSIVE")
        self.assertNotIn(str(self.root), json.dumps(result))
        invalid_digest = verify_artifact_integrity(repo, current["composite_hash"], {"model.bin": "not-a-sha256"})
        self.assertEqual(invalid_digest["status"], "INCONCLUSIVE")

    def test_provenance_separates_api_metadata_from_independent_verification(self):
        result = analyze_provenance({
            "platform": "github", "owner": "acme", "repo_name": "model", "full_name": "acme/model",
            "repository_url": "https://github.com/acme/model", "default_branch": "main",
            "created_at": "2024-01-01T00:00:00Z", "updated_at": "2025-01-01T00:00:00Z",
            "releases": [{"tag_name": "v1", "author": "publisher"}],
            "commits": [{"sha": "abcdef", "verified_signature": True}],
            "license": {"name": "Apache-2.0"},
        }, "2026-11-30T10:00:00Z")
        details = result["raw_details"]
        self.assertTrue(details["metadata_retrieved"])
        self.assertEqual(details["metadata_source"], "GitHub REST API")
        self.assertEqual(details["revision"], "abcdef")
        self.assertFalse(details["independently_verified"])
        self.assertFalse(details["publisher_authenticity_verified"])
        self.assertEqual(details["assessment_timestamp"], "2026-11-30T10:00:00Z")
        unavailable = analyze_provenance(None)
        self.assertFalse(unavailable["raw_details"]["metadata_retrieved"])

    def test_report_includes_completeness_provenance_and_integrity_separately(self):
        output = self.root / "reports"
        with patch.object(Config, "REPORTS_DIR", output):
            result = generate_pdf_report({
                "artifact": {"assessment_id": "TEST-REPORT", "repository_url": "https://github.com/acme/model",
                             "platform": "github", "owner": "acme", "repo_name": "model", "submitted_at": "2026-11-30"},
                "scans": {
                    "sbom": {"status": "PASS", "raw_details": {"completeness": "partial", "component_count": 2,
                              "completeness_reasons": ["model weights unavailable"]}},
                    "provenance": {"status": "WARNING", "raw_details": {"metadata_retrieved": True,
                                     "metadata_source": "GitHub REST API", "revision": "main",
                                     "publisher_authenticity_verified": False}},
                    "integrity": {"status": "PASS", "raw_details": {"file_count": 3, "comparison": "no baseline",
                                    "verification": {"modified_files": [], "added_files": [], "missing_files": [], "unchanged_files": []}}},
                }, "policy_decision": {"decision": "REVIEW", "risk_classification": "LOW", "violations": []},
            })
        self.assertTrue(Path(result["report_path"]).is_file())


if __name__ == "__main__":
    unittest.main()
