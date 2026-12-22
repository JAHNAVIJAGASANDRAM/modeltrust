"""Administrator-only monitoring and account management endpoints."""
from collections import Counter
from datetime import date, datetime, timedelta, timezone

from flask import abort, flash, jsonify, redirect, render_template, request, url_for
from flask_login import current_user
from sqlalchemy import or_

from app.admin import admin_bp
from app.admin.audit import list_security_events, record_admin_action
from app.auth.permissions import roles_required
from app.extensions import db
from app.models import ReportAuditLog, ReportPermission, User
from app.models.admin import AdminAuditLog, SecurityEvent
from app.models.user import USER_ROLES
from app.reports.authorization import grant_report_access, revoke_report_access
from config import Config
from database.db import artifact_exists, get_db_connection


def _repository_rows(limit: int = 200) -> list[dict]:
    """Read repository submission metadata only; never select findings or reports."""
    conn = get_db_connection(Config.DATABASE_PATH)
    try:
        rows = conn.execute(
            """SELECT id, assessment_id, platform, owner, repo_name,
                      status, submitted_at, completed_at
               FROM artifacts ORDER BY id DESC LIMIT ?""",
            (limit,),
        ).fetchall()
        return [dict(row) for row in rows]
    finally:
        conn.close()


@admin_bp.get("/")
@roles_required("administrator")
def dashboard():
    now = datetime.now(timezone.utc)
    since = now - timedelta(hours=24)
    conn = get_db_connection(Config.DATABASE_PATH)
    try:
        status_rows = conn.execute(
            "SELECT status, COUNT(*) AS count FROM artifacts GROUP BY status"
        ).fetchall()
    finally:
        conn.close()
    repository_status = {row["status"]: row["count"] for row in status_rows}
    return render_template(
        "admin/dashboard.html",
        title="Admin Application",
        user_count=User.query.count(),
        active_user_count=User.query.filter_by(is_active=True).count(),
        repository_count=sum(repository_status.values()),
        repository_status=repository_status,
        report_grant_count=ReportPermission.query.count(),
        failed_logins_24h=SecurityEvent.query.filter(
            SecurityEvent.event_type == "login_failed", SecurityEvent.created_at >= since
        ).count(),
        recent_events=SecurityEvent.query.order_by(SecurityEvent.created_at.desc()).limit(10).all(),
    )


@admin_bp.get("/users")
@roles_required("administrator")
def users():
    query = request.args.get("q", "").strip()[:120]
    role = request.args.get("role", "").strip()
    if role and role not in USER_ROLES:
        abort(400)
    accounts = User.query
    if query:
        pattern = f"%{query}%"
        accounts = accounts.filter(or_(User.username.ilike(pattern), User.email.ilike(pattern)))
    if role:
        accounts = accounts.filter_by(role=role)
    return render_template(
        "admin/users.html", title="User Management", users=accounts.order_by(User.id).limit(250).all(),
        roles=USER_ROLES, query=query, role_filter=role,
    )


def _active_admin_count() -> int:
    return User.query.filter(
        User.is_active.is_(True),
        or_(User.role == "administrator", User.is_admin.is_(True)),
    ).count()


@admin_bp.post("/users/<int:user_id>/role")
@roles_required("administrator")
def update_user_role(user_id: int):
    account = db.session.get(User, user_id)
    if account is None:
        abort(404)
    role = request.form.get("role", "").strip()
    if role not in USER_ROLES:
        abort(400)
    previous_role = "administrator" if account.has_role("administrator") else account.role
    is_admin_after = role == "administrator"
    if account.id == current_user.id and previous_role == "administrator" and not is_admin_after:
        abort(400, "You cannot remove your own administrator role.")
    if previous_role == "administrator" and not is_admin_after and account.is_active and _active_admin_count() <= 1:
        abort(400, "At least one active administrator must remain.")
    account.role = role
    account.is_admin = is_admin_after
    db.session.commit()
    record_admin_action("user_role_changed", target_user_id=account.id, details=f"role:{role}")
    flash("Account role updated.", "success")
    return redirect(url_for("admin.users"))


@admin_bp.post("/users/<int:user_id>/status")
@roles_required("administrator")
def update_user_status(user_id: int):
    account = db.session.get(User, user_id)
    if account is None:
        abort(404)
    active_value = request.form.get("active", "").strip().lower()
    if active_value not in {"true", "false"}:
        abort(400)
    active = active_value == "true"
    if not active and account.id == current_user.id:
        abort(400, "You cannot deactivate your own account.")
    if not active and account.is_active and account.has_role("administrator") and _active_admin_count() <= 1:
        abort(400, "At least one active administrator must remain.")
    account.is_active = active
    db.session.commit()
    record_admin_action("user_activated" if active else "user_deactivated", target_user_id=account.id)
    flash("Account status updated.", "success")
    return redirect(url_for("admin.users"))


@admin_bp.get("/repositories")
@roles_required("administrator")
def repositories():
    return render_template("admin/repositories.html", title="Repository Monitoring", repositories=_repository_rows())


@admin_bp.get("/permissions")
@roles_required("administrator")
def permissions():
    grants = ReportPermission.query.order_by(ReportPermission.created_at.desc()).limit(250).all()
    repository_map = {row["id"]: row for row in _repository_rows(limit=1000)}
    return render_template(
        "admin/permissions.html", title="Report Permissions", grants=grants,
        repositories=repository_map, all_users=User.query.order_by(User.username).all(),
    )


@admin_bp.post("/reports/<int:artifact_id>/permissions")
@roles_required("administrator")
def change_report_permission(artifact_id: int):
    return _set_report_permission(artifact_id)


@admin_bp.post("/permissions")
@roles_required("administrator")
def grant_report_permission_from_form():
    raw_artifact_id = request.form.get("artifact_id", "").strip()
    if not raw_artifact_id.isdecimal():
        abort(400)
    return _set_report_permission(int(raw_artifact_id), force_action="grant")


def _set_report_permission(artifact_id: int, force_action: str | None = None):
    if not artifact_exists(artifact_id):
        abort(404)
    action = force_action or request.form.get("action", "").strip().lower()
    raw_user_id = request.form.get("user_id", "").strip()
    if action not in {"grant", "revoke"} or not raw_user_id.isdecimal():
        abort(400)
    target = db.session.get(User, int(raw_user_id))
    if target is None:
        abort(404)
    if action == "grant":
        changed = grant_report_access(artifact_id, target.id)
    else:
        changed = revoke_report_access(artifact_id, target.id)
    record_admin_action(
        f"report_permission_{action}", target_user_id=target.id, artifact_id=artifact_id,
        details="changed" if changed else "no_change",
    )
    flash("Report access updated." if changed else "No permission change was needed.", "success")
    return redirect(url_for("admin.permissions"))


@admin_bp.get("/security")
@roles_required("administrator")
def security():
    category = request.args.get("category", "").strip()
    outcome = request.args.get("outcome", "").strip()
    raw_actor = request.args.get("actor", "").strip()
    raw_page = request.args.get("page", "1").strip()
    allowed_categories = {
        "authentication", "authorization", "account_management", "administrative",
        "report_access", "report_permission", "governance",
    }
    allowed_outcomes = {"success", "failure", "denied", "completed"}
    if category and category not in allowed_categories:
        abort(400)
    if outcome and outcome not in allowed_outcomes:
        abort(400)
    if raw_actor and not raw_actor.isdecimal():
        abort(400)
    if not raw_page.isdecimal() or int(raw_page) < 1:
        abort(400)
    try:
        start_date = date.fromisoformat(request.args["start_date"]) if request.args.get("start_date") else None
        end_date = date.fromisoformat(request.args["end_date"]) if request.args.get("end_date") else None
    except ValueError:
        abort(400)
    if start_date and end_date and start_date > end_date:
        abort(400)
    page = int(raw_page)
    start = datetime.combine(start_date, datetime.min.time(), tzinfo=timezone.utc) if start_date else None
    end = datetime.combine(end_date + timedelta(days=1), datetime.min.time(), tzinfo=timezone.utc) if end_date else None
    events, total = list_security_events(
        category=category, outcome=outcome, actor_id=int(raw_actor) if raw_actor else None,
        start=start, end=end, page=page, per_page=50,
    )
    cutoff = datetime.now(timezone.utc) - timedelta(minutes=15)
    recent = SecurityEvent.query.filter(
        SecurityEvent.event_type == "login_failed", SecurityEvent.created_at >= cutoff
    ).all()
    counts = Counter(event.ip_address or "unknown" for event in recent)
    suspicious_ips = sorted(
        ((ip, count) for ip, count in counts.items() if count >= 5), key=lambda row: (-row[1], row[0])
    )
    return render_template(
        "admin/security.html", title="Security Monitoring", events=events,
        suspicious_ips=suspicious_ips, categories=sorted(allowed_categories),
        outcomes=sorted(allowed_outcomes), actors=User.query.order_by(User.username).all(),
        filters={"category": category, "outcome": outcome, "actor": raw_actor,
                 "start_date": start_date.isoformat() if start_date else "",
                 "end_date": end_date.isoformat() if end_date else ""},
        page=page, per_page=50, total=total, page_count=max(1, (total + 49) // 50),
    )


@admin_bp.get("/security/events")
@roles_required("administrator")
def security_events_api():
    """Administrator-only filtered view of the existing security and audit records."""
    category = request.args.get("category", "").strip()
    outcome = request.args.get("outcome", "").strip()
    actor = request.args.get("actor", "").strip()
    page = request.args.get("page", "1").strip()
    if category and category not in {
        "authentication", "authorization", "account_management", "administrative",
        "report_access", "report_permission", "governance",
    }:
        abort(400)
    if outcome and outcome not in {"success", "failure", "denied", "completed"}:
        abort(400)
    if (actor and not actor.isdecimal()) or not page.isdecimal() or int(page) < 1:
        abort(400)
    try:
        start_date = date.fromisoformat(request.args["start_date"]) if request.args.get("start_date") else None
        end_date = date.fromisoformat(request.args["end_date"]) if request.args.get("end_date") else None
    except ValueError:
        abort(400)
    if start_date and end_date and start_date > end_date:
        abort(400)
    start = datetime.combine(start_date, datetime.min.time(), tzinfo=timezone.utc) if start_date else None
    end = datetime.combine(end_date + timedelta(days=1), datetime.min.time(), tzinfo=timezone.utc) if end_date else None
    rows, total = list_security_events(
        category=category, outcome=outcome, actor_id=int(actor) if actor else None,
        start=start, end=end, page=int(page), per_page=50,
    )
    return jsonify({"events": rows, "page": int(page), "per_page": 50, "total": total})


@admin_bp.get("/audit")
@roles_required("administrator")
def audit():
    entries = []
    for row in AdminAuditLog.query.order_by(AdminAuditLog.created_at.desc()).limit(150).all():
        entries.append({"created_at": row.created_at, "actor": row.actor.username,
                        "action": row.action, "target": row.target_user.username if row.target_user else "—",
                        "artifact_id": row.artifact_id, "details": row.details})
    for row in ReportAuditLog.query.order_by(ReportAuditLog.created_at.desc()).limit(150).all():
        entries.append({"created_at": row.created_at, "actor": row.actor.username,
                        "action": row.action, "target": row.target_user.username if row.target_user else "—",
                        "artifact_id": row.artifact_id, "details": ""})
    entries.sort(key=lambda item: item["created_at"], reverse=True)
    return render_template("admin/audit.html", title="Audit Log", entries=entries[:200])
