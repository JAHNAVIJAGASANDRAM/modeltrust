"""Security event metadata migration preserves existing event rows in isolation."""
import importlib.util
from pathlib import Path
import unittest

from alembic.migration import MigrationContext
from alembic.operations import Operations
from sqlalchemy import create_engine, inspect, text


class SecurityMonitoringMigrationTests(unittest.TestCase):
    def test_upgrade_adds_event_metadata_without_losing_existing_events(self):
        migration_path = Path(__file__).resolve().parents[1] / "migrations" / "versions" / "7c4a20261222_security_event_metadata.py"
        spec = importlib.util.spec_from_file_location("security_event_migration_test", migration_path)
        migration = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(migration)
        engine = create_engine("sqlite://")
        with engine.begin() as connection:
            connection.execute(text("CREATE TABLE users (id INTEGER PRIMARY KEY)"))
            connection.execute(text(
                "CREATE TABLE security_events (id INTEGER PRIMARY KEY, event_type VARCHAR(32) NOT NULL, "
                "identity_fingerprint VARCHAR(64) NOT NULL DEFAULT '', ip_address VARCHAR(45), "
                "created_at DATETIME NOT NULL)"
            ))
            connection.execute(text(
                "INSERT INTO security_events (id, event_type, identity_fingerprint, created_at) "
                "VALUES (1, 'login_failed', 'fingerprint', '2026-12-22 00:00:00')"
            ))
            context = MigrationContext.configure(connection)
            with Operations.context(context):
                migration.upgrade()
            columns = {column["name"] for column in inspect(connection).get_columns("security_events")}
            self.assertTrue({"category", "outcome", "actor_user_id", "target_type", "target_id", "metadata_json"}.issubset(columns))
            row = connection.execute(text("SELECT * FROM security_events WHERE id=1")).mappings().one()
            self.assertEqual(row["event_type"], "login_failed")
            self.assertEqual(row["category"], "authentication")
            self.assertEqual(row["outcome"], "failure")
            with Operations.context(context):
                migration.downgrade()
            self.assertEqual(connection.execute(text("SELECT COUNT(*) FROM security_events")).scalar_one(), 1)
        engine.dispose()


if __name__ == "__main__":
    unittest.main()
