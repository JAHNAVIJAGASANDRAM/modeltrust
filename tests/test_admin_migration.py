"""The admin schema migration can upgrade and downgrade an isolated database."""
import importlib.util
from pathlib import Path
import unittest

from alembic.migration import MigrationContext
from alembic.operations import Operations
from sqlalchemy import create_engine, inspect, text


class AdminMigrationTests(unittest.TestCase):
    def test_admin_migration_adds_account_status_audit_and_security_tables(self):
        migration_path = Path(__file__).resolve().parents[1] / "migrations" / "versions" / "cb37fa912e10_add_admin_application.py"
        spec = importlib.util.spec_from_file_location("admin_migration_test", migration_path)
        migration = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(migration)
        engine = create_engine("sqlite://")
        with engine.begin() as connection:
            connection.execute(text("CREATE TABLE users (id INTEGER PRIMARY KEY)"))
            context = MigrationContext.configure(connection)
            with Operations.context(context):
                migration.upgrade()
            inspector = inspect(connection)
            self.assertIn("is_active", {column["name"] for column in inspector.get_columns("users")})
            self.assertIn("admin_audit_logs", inspector.get_table_names())
            self.assertIn("security_events", inspector.get_table_names())
            with Operations.context(context):
                migration.downgrade()
            inspector = inspect(connection)
            self.assertNotIn("admin_audit_logs", inspector.get_table_names())
            self.assertNotIn("security_events", inspector.get_table_names())
            self.assertNotIn("is_active", {column["name"] for column in inspector.get_columns("users")})
        engine.dispose()


if __name__ == "__main__":
    unittest.main()
