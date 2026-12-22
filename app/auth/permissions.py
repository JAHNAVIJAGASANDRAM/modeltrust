"""Server-side role checks for authenticated application routes."""
from functools import wraps

from flask import abort, current_app, request
from flask_login import current_user

from app.admin.audit import record_security_event


def roles_required(*roles: str):
    """Require authentication and one of the allowed account roles."""
    if not roles:
        raise ValueError("At least one role must be specified.")

    def decorator(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            if not current_user.is_authenticated:
                record_security_event(
                    "authorization_denied", category="authorization", outcome="denied",
                    target_type="route", target_id=request.endpoint or "unmatched_route",
                    metadata={"reason": "authentication_required", "method": request.method},
                )
                return current_app.login_manager.unauthorized()
            if not current_user.is_active:
                record_security_event(
                    "authorization_denied", category="authorization", outcome="denied",
                    actor_user_id=current_user.id, target_type="route",
                    target_id=request.endpoint or "unmatched_route",
                    metadata={"reason": "inactive_account", "method": request.method},
                )
                abort(403)
            if not current_user.has_role(*roles):
                record_security_event(
                    "authorization_denied", category="authorization", outcome="denied",
                    actor_user_id=current_user.id, target_type="route",
                    target_id=request.endpoint or "unmatched_route",
                    metadata={"reason": "role_required", "method": request.method},
                )
                abort(403)
            return view(*args, **kwargs)

        return wrapped

    return decorator
