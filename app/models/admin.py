"""Security events and administrative audit records."""
from datetime import datetime, timezone

from app.extensions import db


class AdminAuditLog(db.Model):
    __tablename__ = "admin_audit_logs"
    __table_args__ = (
        db.Index("ix_admin_audit_created_at", "created_at"),
        db.Index("ix_admin_audit_actor_created", "actor_user_id", "created_at"),
    )

    id = db.Column(db.Integer, primary_key=True)
    actor_user_id = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="RESTRICT"), nullable=False)
    target_user_id = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="SET NULL"))
    artifact_id = db.Column(db.Integer)
    action = db.Column(db.String(48), nullable=False)
    details = db.Column(db.String(500), nullable=False, default="")
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc))

    actor = db.relationship("User", foreign_keys=[actor_user_id])
    target_user = db.relationship("User", foreign_keys=[target_user_id])


class SecurityEvent(db.Model):
    __tablename__ = "security_events"
    __table_args__ = (db.Index("ix_security_events_created_at", "created_at"),)

    id = db.Column(db.Integer, primary_key=True)
    event_type = db.Column(db.String(32), nullable=False)
    identity_fingerprint = db.Column(db.String(64), nullable=False, default="")
    ip_address = db.Column(db.String(45))
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc))
