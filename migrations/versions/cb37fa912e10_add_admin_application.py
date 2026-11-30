"""add administrative account, audit, and security event support

Revision ID: cb37fa912e10
Revises: 1cbdfbc7a211
Create Date: 2026-11-30
"""
from alembic import op
import sqlalchemy as sa


revision = "cb37fa912e10"
down_revision = "1cbdfbc7a211"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column(
        "users",
        sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.true()),
    )
    op.create_table(
        "admin_audit_logs",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("actor_user_id", sa.Integer(), nullable=False),
        sa.Column("target_user_id", sa.Integer(), nullable=True),
        sa.Column("artifact_id", sa.Integer(), nullable=True),
        sa.Column("action", sa.String(length=48), nullable=False),
        sa.Column("details", sa.String(length=500), nullable=False, server_default=""),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["actor_user_id"], ["users.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["target_user_id"], ["users.id"], ondelete="SET NULL"),
    )
    op.create_index("ix_admin_audit_created_at", "admin_audit_logs", ["created_at"])
    op.create_index("ix_admin_audit_actor_created", "admin_audit_logs", ["actor_user_id", "created_at"])
    op.create_table(
        "security_events",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("event_type", sa.String(length=32), nullable=False),
        sa.Column("identity_fingerprint", sa.String(length=64), nullable=False, server_default=""),
        sa.Column("ip_address", sa.String(length=45), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_security_events_created_at", "security_events", ["created_at"])


def downgrade():
    op.drop_index("ix_security_events_created_at", table_name="security_events")
    op.drop_table("security_events")
    op.drop_index("ix_admin_audit_actor_created", table_name="admin_audit_logs")
    op.drop_index("ix_admin_audit_created_at", table_name="admin_audit_logs")
    op.drop_table("admin_audit_logs")
    op.drop_column("users", "is_active")
