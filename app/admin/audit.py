"""Helpers for non-sensitive administrator audit events."""
from datetime import datetime, timezone
import hashlib
import hmac
import json

from flask import current_app, request
from flask_login import current_user
from sqlalchemy import String, case, cast, func, literal, select, union_all

from app.extensions import db
from app.models.admin import AdminAuditLog, SecurityEvent
from app.models.report_access import ReportAuditLog
from app.models.user import User
from modules.security.findings import sanitize_secrets


def record_admin_action(action: str, *, target_user_id: int | None = None,
                        artifact_id: int | None = None, details: str = "") -> None:
    db.session.add(AdminAuditLog(
        actor_user_id=current_user.id,
        target_user_id=target_user_id,
        artifact_id=artifact_id,
        action=action,
        details=str(sanitize_secrets(details))[:500],
        created_at=datetime.now(timezone.utc),
    ))
    db.session.commit()


def _identity_fingerprint(identity: str) -> str:
    normalized = identity.strip().lower()[:320]
    if not normalized:
        return ""
    return hmac.new(
        str(current_app.config["SECRET_KEY"]).encode("utf-8"),
        normalized.encode("utf-8"), hashlib.sha256,
    ).hexdigest()


def record_security_event(
    event_type: str,
    *,
    category: str,
    outcome: str,
    actor_user_id: int | None = None,
    target_type: str | None = None,
    target_id: str | int | None = None,
    metadata: dict | None = None,
    identity: str | None = None,
) -> SecurityEvent:
    """Persist a structured event without storing raw request or finding data."""
    if actor_user_id is None:
        try:
            if current_user.is_authenticated:
                actor_user_id = current_user.id
        except (RuntimeError, AttributeError):
            actor_user_id = None
    safe_metadata = sanitize_secrets(metadata or {})
    metadata_json = json.dumps(safe_metadata, sort_keys=True, separators=(",", ":"))
    if len(metadata_json) > 2000:
        metadata_json = json.dumps({"metadata_truncated": True}, separators=(",", ":"))
    event = SecurityEvent(
        event_type=event_type[:32],
        category=category[:32],
        outcome=outcome[:16],
        actor_user_id=actor_user_id,
        target_type=target_type[:32] if target_type else None,
        target_id=str(target_id)[:64] if target_id is not None else None,
        metadata_json=metadata_json,
        identity_fingerprint=_identity_fingerprint(identity) if identity else "",
        ip_address=request.remote_addr,
        created_at=datetime.now(timezone.utc),
    )
    db.session.add(event)
    db.session.commit()
    return event


def record_failed_login(email: str, *, actor_user_id: int | None = None) -> None:
    """Store a failed authentication with a one-way identity fingerprint."""
    record_security_event(
        "login_failed", category="authentication", outcome="failure",
        actor_user_id=actor_user_id, identity=email,
    )


def _monitoring_query():
    """Union existing audit records into one paginatable monitoring stream."""
    security = select(
        (literal("security:") + cast(SecurityEvent.id, String)).label("event_id"),
        SecurityEvent.category.label("category"),
        SecurityEvent.event_type.label("action"),
        SecurityEvent.outcome.label("outcome"),
        SecurityEvent.actor_user_id.label("actor_user_id"),
        User.username.label("actor"),
        SecurityEvent.target_type.label("target_type"),
        SecurityEvent.target_id.label("target_id"),
        SecurityEvent.metadata_json.label("details"),
        SecurityEvent.ip_address.label("source_ip"),
        SecurityEvent.created_at.label("created_at"),
    ).outerjoin(User, User.id == SecurityEvent.actor_user_id)

    admin_category = case(
        (AdminAuditLog.action.like("report_permission_%"), literal("report_permission")),
        (AdminAuditLog.action.in_(("user_role_changed", "user_activated", "user_deactivated")),
         literal("account_management")),
        else_=literal("administrative"),
    )
    admin_target_type = case(
        (AdminAuditLog.target_user_id.is_not(None), literal("account")),
        (AdminAuditLog.artifact_id.is_not(None), literal("artifact")),
        else_=literal(None),
    )
    admin_target_id = case(
        (AdminAuditLog.target_user_id.is_not(None), cast(AdminAuditLog.target_user_id, String)),
        (AdminAuditLog.artifact_id.is_not(None), cast(AdminAuditLog.artifact_id, String)),
        else_=literal(None),
    )
    admin = select(
        (literal("admin:") + cast(AdminAuditLog.id, String)).label("event_id"),
        admin_category.label("category"), AdminAuditLog.action.label("action"),
        literal("success").label("outcome"), AdminAuditLog.actor_user_id.label("actor_user_id"),
        User.username.label("actor"), admin_target_type.label("target_type"),
        admin_target_id.label("target_id"), AdminAuditLog.details.label("details"),
        literal(None).label("source_ip"),
        AdminAuditLog.created_at.label("created_at"),
    ).join(User, User.id == AdminAuditLog.actor_user_id).where(
        ~AdminAuditLog.action.like("report_permission_%")
    )

    report_category = case(
        (ReportAuditLog.action.in_(("permission_granted", "permission_revoked")),
         literal("report_permission")),
        else_=literal("report_access"),
    )
    report_target_type = case(
        (ReportAuditLog.action.in_(("permission_granted", "permission_revoked")),
         literal("report_permission")),
        else_=literal("artifact"),
    )
    permission_target_id = (
        cast(ReportAuditLog.artifact_id, String) + literal(":user:")
        + cast(ReportAuditLog.target_user_id, String)
    )
    report_target_id = case(
        (ReportAuditLog.action.in_(("permission_granted", "permission_revoked")), permission_target_id),
        else_=cast(ReportAuditLog.artifact_id, String),
    )
    report = select(
        (literal("report:") + cast(ReportAuditLog.id, String)).label("event_id"),
        report_category.label("category"), ReportAuditLog.action.label("action"),
        literal("success").label("outcome"), ReportAuditLog.actor_user_id.label("actor_user_id"),
        User.username.label("actor"), report_target_type.label("target_type"),
        report_target_id.label("target_id"),
        literal("").label("details"), ReportAuditLog.ip_address.label("source_ip"),
        ReportAuditLog.created_at.label("created_at"),
    ).join(User, User.id == ReportAuditLog.actor_user_id)
    return union_all(security, admin, report).subquery("security_monitor_events")


def list_security_events(
    *, category: str = "", outcome: str = "", actor_id: int | None = None,
    start: datetime | None = None, end: datetime | None = None,
    page: int = 1, per_page: int = 50,
) -> tuple[list[dict], int]:
    """Filter and paginate the combined existing audit streams."""
    events = _monitoring_query()
    statement = select(events)
    if category:
        statement = statement.where(events.c.category == category)
    if outcome:
        statement = statement.where(events.c.outcome == outcome)
    if actor_id is not None:
        statement = statement.where(events.c.actor_user_id == actor_id)
    if start:
        statement = statement.where(events.c.created_at >= start)
    if end:
        statement = statement.where(events.c.created_at < end)
    total = db.session.scalar(select(func.count()).select_from(statement.subquery())) or 0
    rows = db.session.execute(
        statement.order_by(events.c.created_at.desc(), events.c.event_id.desc())
        .offset((page - 1) * per_page).limit(per_page)
    ).mappings().all()
    return [dict(row) for row in rows], total
