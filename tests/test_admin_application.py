"""Isolated tests for administrator monitoring, management, and audit routes."""
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from uuid import uuid4

import config as root_config
import database.db as artifact_db
from app import create_app
from app.extensions import db
from app.models import AdminAuditLog, ReportAuditLog, ReportPermission, SecurityEvent, User


class AdminApplicationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.old_db_path = root_config.Config.DATABASE_PATH
        cls.temp_root = tempfile.TemporaryDirectory(prefix="modeltrust-admin-")
        cls.temp_directory = Path(cls.temp_root.name)

    @classmethod
    def tearDownClass(cls):
        root_config.Config.DATABASE_PATH = cls.old_db_path
        cls.temp_root.cleanup()

    def setUp(self):
        root_config.Config.DATABASE_PATH = self.temp_directory / f"artifacts-{uuid4().hex}.sqlite"
        self.app = create_app("testing")
        self.client = self.app.test_client()
        with self.app.app_context():
            db.create_all()
            self.admin = self._add_user("admin", "admin@example.com", "administrator")
            self.other_admin = self._add_user("admin-two", "admin2@example.com", "administrator")
            self.developer = self._add_user("dev", "dev@example.com", "developer")
            self.reader = self._add_user("reader", "reader@example.com", "authorized_user")
            self.admin_id = self.admin.id
            self.other_admin_id = self.other_admin.id
            self.developer_id = self.developer.id
            self.reader_id = self.reader.id
            db.session.commit()
        with patch.object(artifact_db.logger, "info"):
            artifact_db.init_db(root_config.Config.DATABASE_PATH)
        self.artifact_id = self._add_artifact()

    def tearDown(self):
        with self.app.app_context():
            db.session.remove()
            db.drop_all()

    @staticmethod
    def _add_user(username, email, role):
        user = User(username=username, email=email, role=role, is_admin=(role == "administrator"))
        user.set_password("safe-admin-test-password")
        db.session.add(user)
        db.session.flush()
        return user

    def _add_artifact(self):
        conn = artifact_db.get_db_connection(root_config.Config.DATABASE_PATH)
        try:
            cur = conn.execute(
                """INSERT INTO artifacts
                   (assessment_id, repository_url, platform, owner, repo_name, repo_type, status, submitted_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                ("ADMIN-TEST", "https://github.com/acme/model", "github", "acme", "model",
                 "repository", "COMPLETED", "2026-11-30T00:00:00Z"),
            )
            conn.execute(
                """INSERT INTO scan_results
                   (artifact_id, module_name, status, severity, summary, findings_json,
                    raw_details_json, tool_available, scanned_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (cur.lastrowid, "secret-test", "FAIL", "CRITICAL", "safe summary",
                 '[{"secret":"PRIVATE_FINDING_SENTINEL"}]', "PRIVATE_RAW_SENTINEL", 1,
                 "2026-11-30T00:00:00Z"),
            )
            conn.commit()
            return int(cur.lastrowid)
        finally:
            conn.close()

    def _login(self, email):
        response = self.client.post("/auth/login", data={
            "email": email, "password": "safe-admin-test-password",
        })
        self.assertEqual(response.status_code, 302)

    def _audit_actions(self):
        with self.app.app_context():
            return [item.action for item in AdminAuditLog.query.order_by(AdminAuditLog.id).all()]

    def test_admin_dashboard_statistics_and_user_listing_are_private(self):
        self.assertEqual(self.client.get("/admin/").status_code, 302)
        self._login("dev@example.com")
        self.assertEqual(self.client.get("/admin/").status_code, 403)
        self.client.post("/auth/logout")
        self._login("admin@example.com")
        dashboard = self.client.get("/admin/")
        self.assertEqual(dashboard.status_code, 200)
        self.assertIn(b"Repository assessments", dashboard.data)
        listing = self.client.get("/admin/users")
        self.assertEqual(listing.status_code, 200)
        self.assertIn(b"dev@example.com", listing.data)
        self.assertNotIn(b"scrypt:", listing.data)

    def test_user_role_change_is_audited_and_non_admin_cannot_escalate(self):
        self._login("dev@example.com")
        response = self.client.post(f"/admin/users/{self.reader_id}/role", data={"role": "administrator"})
        self.assertEqual(response.status_code, 403)
        with self.app.app_context():
            self.assertEqual(db.session.get(User, self.reader_id).role, "authorized_user")
        self.client.post("/auth/logout")
        self._login("admin@example.com")
        response = self.client.post(f"/admin/users/{self.reader_id}/role", data={"role": "developer"})
        self.assertEqual(response.status_code, 302)
        with self.app.app_context():
            self.assertEqual(db.session.get(User, self.reader_id).role, "developer")
        self.assertIn("user_role_changed", self._audit_actions())
        self.assertEqual(self.client.post(f"/admin/users/{self.reader_id}/role", data={"role": "root"}).status_code, 400)
        self.assertEqual(self.client.post("/admin/users/99999/role", data={"role": "developer"}).status_code, 404)
        self.assertEqual(self.client.post(f"/admin/users/{self.admin_id}/role", data={"role": "developer"}).status_code, 400)

    def test_account_status_management_blocks_disabled_sessions_and_last_admin_lockout(self):
        self._login("admin@example.com")
        self.assertEqual(self.client.post(f"/admin/users/{self.admin_id}/status", data={"active": "false"}).status_code, 400)
        self.assertEqual(self.client.post(f"/admin/users/{self.other_admin_id}/status", data={"active": "false"}).status_code, 302)
        self.assertIn("user_deactivated", self._audit_actions())
        self.assertEqual(self.client.post(f"/admin/users/{self.other_admin_id}/status", data={"active": "true"}).status_code, 302)
        self.assertIn("user_activated", self._audit_actions())
        with self.app.app_context():
            self.assertTrue(db.session.get(User, self.other_admin_id).is_active)
        # An already signed-in disabled account cannot continue through protected routes.
        self.client.post("/auth/logout")
        self._login("dev@example.com")
        with self.app.app_context():
            dev = db.session.get(User, self.developer_id)
            dev.is_active = False
            db.session.commit()
        self.assertIn(self.client.get("/dashboard").status_code, (302, 403))

    def test_repository_and_assessment_status_monitoring_excludes_findings(self):
        self._login("admin@example.com")
        response = self.client.get("/admin/repositories")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"acme/model", response.data)
        self.assertIn(b"COMPLETED", response.data)
        self.assertNotIn(b"PRIVATE_FINDING_SENTINEL", response.data)
        self.assertNotIn(b"PRIVATE_RAW_SENTINEL", response.data)

    def test_permission_management_validates_report_ids_and_audits_grant_revoke(self):
        self._login("admin@example.com")
        view = self.client.get("/admin/permissions")
        self.assertEqual(view.status_code, 200)
        grant = self.client.post("/admin/permissions", data={
            "artifact_id": str(self.artifact_id), "user_id": str(self.reader_id),
        })
        self.assertEqual(grant.status_code, 302)
        with self.app.app_context():
            self.assertIsNotNone(ReportPermission.query.filter_by(
                artifact_id=self.artifact_id, user_id=self.reader_id,
            ).first())
            self.assertIn("permission_granted", [row.action for row in ReportAuditLog.query.all()])
        self.assertIn("report_permission_grant", self._audit_actions())
        revoke = self.client.post(f"/admin/reports/{self.artifact_id}/permissions", data={
            "action": "revoke", "user_id": str(self.reader_id),
        })
        self.assertEqual(revoke.status_code, 302)
        with self.app.app_context():
            self.assertIsNone(ReportPermission.query.filter_by(
                artifact_id=self.artifact_id, user_id=self.reader_id,
            ).first())
            self.assertIn("permission_revoked", [row.action for row in ReportAuditLog.query.all()])
        self.assertIn("report_permission_revoke", self._audit_actions())
        self.assertEqual(self.client.post("/admin/permissions", data={
            "artifact_id": "99999", "user_id": str(self.reader_id),
        }).status_code, 404)
        self.assertEqual(self.client.post(f"/admin/reports/{self.artifact_id}/permissions", data={
            "action": "grant", "user_id": "99999",
        }).status_code, 404)

    def test_suspicious_activity_and_audit_pages_show_events_without_credentials(self):
        for _ in range(5):
            self.client.post("/auth/login", data={
                "email": "person@example.com", "password": "incorrect-password",
            }, environ_base={"REMOTE_ADDR": "203.0.113.7"})
        self._login("admin@example.com")
        security = self.client.get("/admin/security")
        self.assertEqual(security.status_code, 200)
        self.assertIn(b"203.0.113.7", security.data)
        self.assertIn(b"attempts", security.data)
        self.assertNotIn(b"incorrect-password", security.data)
        with self.app.app_context():
            self.assertEqual(SecurityEvent.query.filter_by(event_type="login_failed").count(), 5)
        self.client.post(f"/admin/users/{self.reader_id}/role", data={"role": "developer"})
        audit = self.client.get("/admin/audit")
        self.assertEqual(audit.status_code, 200)
        self.assertIn(b"user_role_changed", audit.data)

    def test_all_admin_pages_and_mutations_deny_non_admin_users(self):
        self._login("dev@example.com")
        for path in ("/admin/", "/admin/users", "/admin/repositories", "/admin/permissions",
                     "/admin/security", "/admin/audit"):
            with self.subTest(path=path):
                self.assertEqual(self.client.get(path).status_code, 403)
        self.assertEqual(self.client.post("/admin/permissions", data={
            "artifact_id": str(self.artifact_id), "user_id": str(self.reader_id),
        }).status_code, 403)
        self.assertEqual(self.client.post(f"/admin/reports/{self.artifact_id}/permissions", data={
            "action": "grant", "user_id": str(self.reader_id),
        }).status_code, 403)

    def test_admin_mutations_require_csrf_tokens(self):
        self._login("admin@example.com")
        self.app.config["WTF_CSRF_ENABLED"] = True
        response = self.client.post(f"/admin/users/{self.reader_id}/role", data={"role": "developer"})
        self.assertEqual(response.status_code, 400)


if __name__ == "__main__":
    unittest.main()
