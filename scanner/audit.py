from __future__ import annotations

"""Append-only audit trail.

Use ``log_audit`` from any service/view layer. It never blocks the caller on
failure — exceptions are swallowed and logged to stderr only.
"""

import logging
from typing import Any

from django.http import HttpRequest

from scanner.models import AuditLog

logger = logging.getLogger(__name__)


def _client_ip(request: HttpRequest | None) -> str:
    if request is None:
        return ""
    forwarded = request.META.get("HTTP_X_FORWARDED_FOR", "")
    if forwarded:
        return forwarded.split(",")[0].strip()[:64]
    ip = request.META.get("REMOTE_ADDR", "") or ""
    return ip[:64]


def _user_agent(request: HttpRequest | None) -> str:
    if request is None:
        return ""
    ua = request.META.get("HTTP_USER_AGENT", "") or ""
    return ua[:512]


def log_audit(
    action: str,
    *,
    resource_type: str = "",
    resource_id: str = "",
    actor=None,
    request: HttpRequest | None = None,
    metadata: dict[str, Any] | None = None,
    ip: str = "",
    user_agent: str = "",
) -> None:
    try:
        actor_id = None
        actor_type = "system"
        if actor is not None:
            actor_type = "staff" if getattr(actor, "is_staff", False) else "user"
            actor_id = getattr(actor, "pk", None)
            if actor_id is not None:
                actor_id = int(actor_id)
        if not metadata:
            metadata = {}

        AuditLog.objects.create(
            actor_id=actor_id,
            actor_type=actor_type,
            action=action[:64],
            resource_type=resource_type[:32],
            resource_id=str(resource_id)[:128],
            ip=(ip or _client_ip(request))[:64],
            user_agent=(user_agent or _user_agent(request))[:512],
            metadata=metadata,
        )
    except Exception:
        logger.exception("audit log failed action=%s resource=%s/%s", action, resource_type, resource_id)


def audit_action(action: str, resource_type: str = ""):
    """Decorator wrapping a view function so success gets audited automatically."""

    def decorator(view):
        def wrapper(request, *args, **kwargs):
            result = view(request, *args, **kwargs)
            log_audit(action, resource_type=resource_type, actor=getattr(request, "user", None), request=request)
            return result

        return wrapper

    return decorator
