"""Helpers for non-sensitive administrator audit events."""
from datetime import datetime, timezone
import hashlib
import hmac

from flask import current_app, request
from flask_login import current_user

from app.extensions import db
from app.models.admin import AdminAuditLog, SecurityEvent


def record_admin_action(action: str, *, target_user_id: int | None = None,
                        artifact_id: int | None = None, details: str = "") -> None:
    db.session.add(AdminAuditLog(
        actor_user_id=current_user.id,
        target_user_id=target_user_id,
        artifact_id=artifact_id,
        action=action,
        details=details[:500],
        created_at=datetime.now(timezone.utc),
    ))
    db.session.commit()


def record_failed_login(email: str) -> None:
    """Store a one-way identity fingerprint and source address for monitoring."""
    normalized = email.strip().lower()[:320]
    fingerprint = hmac.new(
        str(current_app.config["SECRET_KEY"]).encode("utf-8"),
        normalized.encode("utf-8"), hashlib.sha256,
    ).hexdigest() if normalized else ""
    db.session.add(SecurityEvent(
        event_type="login_failed",
        identity_fingerprint=fingerprint,
        ip_address=request.remote_addr,
        created_at=datetime.now(timezone.utc),
    ))
    db.session.commit()
