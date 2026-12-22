"""Focused tests for Feature 7C event capture and administrator monitoring."""
from datetime import datetime, timedelta, timezone
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import config as root_config
import database.db as artifact_db
from app import create_app
from app.admin.audit import list_security_events, record_admin_action, record_security_event
from app.extensions import db
from app.models import AdminAuditLog, ReportAuditLog, SecurityEvent, User


class SecurityMonitoringTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.old_db_path = root_config.Config.DATABASE_PATH
        cls.temp_root = tempfile.TemporaryDirectory(prefix="modeltrust-security-monitor-")
        cls.root = Path(cls.temp_root.name)

    @classmethod
    def tearDownClass(cls):
        root_config.Config.DATABASE_PATH = cls.old_db_path
        cls.temp_root.cleanup()

    def setUp(self):
        root_config.Config.DATABASE_PATH = self.root / "artifacts.sqlite"
        self.app = create_app("testing")
        self.app.config.update(SQLALCHEMY_DATABASE_URI=f"sqlite:///{self.root / 'auth.sqlite'}")
        self.client = self.app.test_client()
        with self.app.app_context():
            db.drop_all()
            db.create_all()
            self.admin_id = self._create_user("audit-admin", "audit-admin@example.com", "administrator")
            self.developer_id = self._create_user("audit-dev", "audit-dev@example.com", "developer")
            self.reader_id = self._create_user("audit-reader", "audit-reader@example.com", "authorized_user")
            db.session.commit()
        with patch.object(artifact_db.logger, "info"):
            artifact_db.init_db(root_config.Config.DATABASE_PATH)

    def tearDown(self):
        with self.app.app_context():
            db.session.remove()
            db.drop_all()

    @staticmethod
    def _create_user(username, email, role):
        user = User(username=username, email=email, role=role, is_admin=(role == "administrator"))
        user.set_password("safe-monitor-test-password")
        db.session.add(user)
        db.session.flush()
        return user.id

    def _login(self, email):
        response = self.client.post("/auth/login", data={
            "email": email, "password": "safe-monitor-test-password",
        })
        self.assertEqual(response.status_code, 302)

    def test_successful_and_failed_authentication_are_audited_without_credentials(self):
        self.client.post("/auth/login", data={
            "email": "missing@example.com", "password": "never-store-this-password",
        })
        self._login("audit-dev@example.com")
        self.client.post("/auth/logout")
        with self.app.app_context():
            events = SecurityEvent.query.order_by(SecurityEvent.id).all()
            self.assertEqual([event.event_type for event in events], [
                "login_failed", "login_succeeded", "logout_succeeded",
            ])
            self.assertEqual([event.outcome for event in events], ["failure", "success", "success"])
            self.assertIsNone(events[0].actor_user_id)
            self.assertEqual(events[1].actor_user_id, self.developer_id)
            self.assertTrue(events[0].identity_fingerprint)
            self.assertNotIn("never-store-this-password", str(events[0].metadata_json))

    def test_event_metadata_is_redacted_and_missing_actor_or_target_is_supported(self):
        with self.app.test_request_context("/event", environ_base={"REMOTE_ADDR": "203.0.113.8"}):
            with self.app.app_context():
                event = record_security_event(
                    "system_notice", category="administrative", outcome="completed",
                    metadata={"message": "token=ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890"},
                )
                self.assertIsNone(event.actor_user_id)
                self.assertIsNone(event.target_type)
                self.assertIn("<redacted>", event.metadata_json)
                self.assertNotIn("ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890", event.metadata_json)
                large = record_security_event(
                    "large_metadata", category="administrative", outcome="completed",
                    metadata={"note": "x" * 3000},
                )
                self.assertEqual(json.loads(large.metadata_json), {"metadata_truncated": True})

    def test_existing_admin_and_report_audits_share_filtered_paginated_monitor(self):
        self._login("audit-admin@example.com")
        now = datetime.now(timezone.utc)
        with self.app.test_request_context("/admin-action"):
            with self.app.app_context():
                for index in range(55):
                    db.session.add(SecurityEvent(
                        event_type="login_failed", category="authentication", outcome="failure",
                        identity_fingerprint=f"fingerprint-{index}", ip_address="203.0.113.9",
                        created_at=now - timedelta(seconds=index),
                    ))
                db.session.add(AdminAuditLog(
                    actor_user_id=self.admin_id, action="user_role_changed", details="role:developer",
                    created_at=now,
                ))
                db.session.add(ReportAuditLog(
                    artifact_id=77, actor_user_id=self.admin_id, action="pdf_download", created_at=now,
                ))
                db.session.add(ReportAuditLog(
                    artifact_id=77, actor_user_id=self.admin_id, target_user_id=self.reader_id,
                    action="permission_granted", created_at=now,
                ))
                db.session.commit()
                page_one, total = list_security_events(category="authentication", outcome="failure", page=1)
                page_two, _ = list_security_events(category="authentication", outcome="failure", page=2)
                self.assertEqual(total, 55)
                self.assertEqual(len(page_one), 50)
                self.assertEqual(len(page_two), 5)
                self.assertEqual(list_security_events(category="report_access")[1], 1)
                self.assertEqual(list_security_events(category="report_permission")[1], 1)
                self.assertEqual(list_security_events(category="account_management")[1], 1)
                filtered, filtered_total = list_security_events(
                    category="authentication", outcome="success", actor_id=self.admin_id,
                    start=now - timedelta(minutes=5), end=now + timedelta(minutes=5),
                )
                self.assertEqual(filtered_total, 1)
                self.assertEqual(filtered[0]["actor_user_id"], self.admin_id)

        first = self.client.get("/admin/security?category=authentication&outcome=failure&page=2")
        self.assertEqual(first.status_code, 200)
        self.assertIn(b"page 2 of 2", first.data)
        api = self.client.get("/admin/security/events?category=report_access&outcome=success")
        self.assertEqual(api.status_code, 200)
        self.assertEqual(api.get_json()["total"], 1)
        self.assertEqual(api.get_json()["events"][0]["target_id"], "77")
        auth_api = self.client.get("/admin/security/events?category=authentication&outcome=failure&page=1")
        self.assertEqual(auth_api.get_json()["events"][0]["source_ip"], "203.0.113.9")

    def test_monitoring_routes_deny_developer_and_authorized_user(self):
        self.assertEqual(self.client.get("/admin/security").status_code, 302)
        for email in ("audit-dev@example.com", "audit-reader@example.com"):
            self._login(email)
            self.assertEqual(self.client.get("/admin/security").status_code, 403)
            self.assertEqual(self.client.get("/admin/security/events").status_code, 403)
            self.client.post("/auth/logout")
        with self.app.app_context():
            denied = SecurityEvent.query.filter_by(
                event_type="authorization_denied", category="authorization", outcome="denied",
            ).all()
            self.assertEqual(len(denied), 5)
            self.assertEqual(sum(item.actor_user_id is None for item in denied), 1)
            self.assertTrue(all(
                item.actor_user_id in {None, self.developer_id, self.reader_id} for item in denied
            ))

    def test_admin_action_details_are_redacted_before_storage(self):
        self._login("audit-admin@example.com")
        with self.app.test_request_context("/admin-action"):
            with self.app.app_context():
                # Record through the existing administrator audit service.
                from flask_login import login_user
                login_user(db.session.get(User, self.admin_id))
                record_admin_action("test_action", details="token=ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890")
                row = AdminAuditLog.query.filter_by(action="test_action").one()
                self.assertIn("<redacted>", row.details)
                self.assertNotIn("ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890", row.details)


if __name__ == "__main__":
    unittest.main()
