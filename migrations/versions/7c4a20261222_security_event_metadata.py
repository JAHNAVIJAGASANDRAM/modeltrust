"""add structured metadata to existing security events

Revision ID: 7c4a20261222
Revises: cb37fa912e10
Create Date: 2026-12-22
"""
from alembic import op
import sqlalchemy as sa


revision = "7c4a20261222"
down_revision = "cb37fa912e10"
branch_labels = None
depends_on = None


def upgrade():
    with op.batch_alter_table("security_events") as batch_op:
        batch_op.add_column(
            sa.Column("category", sa.String(length=32), nullable=False, server_default="authentication")
        )
        batch_op.add_column(
            sa.Column("outcome", sa.String(length=16), nullable=False, server_default="failure")
        )
        batch_op.add_column(sa.Column("actor_user_id", sa.Integer(), nullable=True))
        batch_op.create_foreign_key(
            "fk_security_events_actor_user_id_users", "users", ["actor_user_id"], ["id"],
            ondelete="SET NULL",
        )
        batch_op.add_column(sa.Column("target_type", sa.String(length=32), nullable=True))
        batch_op.add_column(sa.Column("target_id", sa.String(length=64), nullable=True))
        batch_op.add_column(
            sa.Column("metadata_json", sa.Text(), nullable=False, server_default="{}")
        )
    op.create_index(
        "ix_security_events_category_created", "security_events", ["category", "created_at"]
    )
    op.create_index(
        "ix_security_events_actor_created", "security_events", ["actor_user_id", "created_at"]
    )


def downgrade():
    op.drop_index("ix_security_events_actor_created", table_name="security_events")
    op.drop_index("ix_security_events_category_created", table_name="security_events")
    with op.batch_alter_table("security_events") as batch_op:
        batch_op.drop_constraint("fk_security_events_actor_user_id_users", type_="foreignkey")
        batch_op.drop_column("metadata_json")
        batch_op.drop_column("target_id")
        batch_op.drop_column("target_type")
        batch_op.drop_column("actor_user_id")
        batch_op.drop_column("outcome")
        batch_op.drop_column("category")
