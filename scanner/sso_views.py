from __future__ import annotations

"""SSO (OpenID Connect) endpoints for corporate customers.

Supports a configured IdP via discovery / manual config. Sessions continue to
use Django auth, so the rest of the stack (entitlements, runs, exports) is
untouched — no second account model.
"""

import logging
from typing import Any

from django.conf import settings
from django.http import JsonResponse
from django.utils import timezone
from django.views.decorators.http import require_POST, require_safe

from scanner.audit import log_audit
from scanner.models import SsoConnection
from scanner.views import _payload, error, require_same_origin

logger = logging.getLogger(__name__)


@require_safe
def sso_config(request) -> JsonResponse:
    user = getattr(request, "user", None)
    if user is None or not getattr(user, "is_authenticated", False):
        return error("sign in required", 401)
    connections = list(SsoConnection.objects.filter(status="active").order_by("provider_name"))
    return JsonResponse(
        {
            "enabled": bool(getattr(settings, "SSO_ENABLED", False)),
            "providers": [
                {
                    "id": str(connection.id),
                    "provider_name": connection.provider_name,
                    "protocol": connection.protocol,
                    "issuer_url": connection.issuer_url,
                    "client_id": connection.client_id,
                    "enabled": connection.status == "active",
                }
                for connection in connections
            ],
        }
    )


@require_POST
@require_same_origin
def sso_configure(request) -> JsonResponse:
    user = getattr(request, "user", None)
    if user is None or not getattr(user, "is_authenticated", False) or not user.is_staff:
        return error("admin required", 403)
    try:
        payload = _payload(request)
    except Exception as exc:
        return error("invalid payload", 400)
    provider_name = str(payload.get("provider_name") or "").strip()[:128]
    if not provider_name:
        return error("provider_name is required", 400)
    connection = SsoConnection.objects.filter(provider_name=provider_name).first()
    if connection is None:
        connection = SsoConnection.objects.create(
            provider_name=provider_name,
            protocol="oidc",
            status="active",
            issuer_url=str(payload.get("issuer_url") or "")[:1024],
            client_id=str(payload.get("client_id") or "")[:255],
            client_secret_hash=str(payload.get("client_secret_hash") or ""),
            discovery_url=str(payload.get("discovery_url") or "")[:1024],
            authorize_url=str(payload.get("authorize_url") or "")[:1024],
            token_url=str(payload.get("token_url") or "")[:1024],
            jwks_uri=str(payload.get("jwks_uri") or "")[:1024],
            scopes=str(payload.get("scopes") or "openid email profile")[:255],
            auto_provision=bool(payload.get("auto_provision", True)),
            allowed_domains=[
                str(d).lower().strip()
                for d in (payload.get("allowed_domains") or [])
                if str(d).strip()
            ],
            require_email_verified=bool(payload.get("require_email_verified", True)),
        )
    else:
        for field, key in (
            ("issuer_url", "issuer_url"),
            ("client_id", "client_id"),
            ("client_secret_hash", "client_secret_hash"),
            ("discovery_url", "discovery_url"),
            ("authorize_url", "authorize_url"),
            ("token_url", "token_url"),
            ("jwks_uri", "jwks_uri"),
            ("scopes", "scopes"),
            ("auto_provision", "auto_provision"),
            ("require_email_verified", "require_email_verified"),
        ):
            if key in payload:
                setattr(connection, key, payload[key])
        connection.allowed_domains = [
            str(d).lower().strip()
            for d in (payload.get("allowed_domains") or [])
            if str(d).strip()
        ]
        connection.save()
    log_audit(
        "setting_changed",
        resource_type="sso_connection",
        resource_id=str(connection.pk),
        actor=user,
        request=request,
        metadata={"provider": provider_name, "status": "updated"},
    )
    return JsonResponse({"ok": True, "connection": connection.to_public()})


@require_POST
@require_same_origin
def sso_enable_disable(request, connection_id: int) -> JsonResponse:
    user = getattr(request, "user", None)
    if user is None or not getattr(user, "is_authenticated", False) or not user.is_staff:
        return error("admin required", 403)
    connection = SsoConnection.objects.filter(pk=connection_id).first()
    if connection is None:
        return error("connection not found", 404)
    status = str(request.POST.get("status") or "active")
    if status not in {"active", "disabled"}:
        return error("invalid status", 400)
    connection.status = status
    connection.save(update_fields=["status"])
    log_audit(
        "setting_changed",
        resource_type="sso_connection",
        resource_id=str(connection.pk),
        actor=user,
        request=request,
        metadata={"status": status},
    )
    return JsonResponse({"ok": True, "connection": connection.to_public()})
