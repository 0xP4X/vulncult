from __future__ import annotations

"""Asset inventory and ASM-style endpoints for corporate customers."""

import logging
from urllib.parse import urlsplit

from django.http import JsonResponse
from django.utils import timezone
from django.views.decorators.http import require_POST, require_safe
from django.views.decorators.csrf import csrf_exempt

from scanner.audit import log_audit
from scanner.entitlements import user_entitlements
from scanner.models import Asset, Run
from scanner.views import _payload, error, require_same_origin

logger = logging.getLogger(__name__)


def _current_user(request):
    if not request.user.is_authenticated or request.user.is_staff:
        return None
    return request.user


def _require_subscriber(user):
    entitlements = user_entitlements(user)
    if not entitlements["subscriber"]:
        return None, JsonResponse(
            {
                "error": "an active subscription is required",
                "code": "subscription_required",
                "upgrade_url": "/pricing#plans",
            },
            status=403,
        )
    return entitlements, None


@require_safe
def assets_list(request) -> JsonResponse:
    user = _current_user(request)
    if user is None:
        return error("sign in required", 401)
    entitlements, denial = _require_subscriber(user)
    if denial is not None:
        return denial
    rows = user.assets.all().order_by("-last_seen_at")
    return JsonResponse({"assets": [row.to_public() for row in rows]})


@require_POST
@require_same_origin
def asset_create(request) -> JsonResponse:
    user = _current_user(request)
    if user is None:
        return error("sign in required", 401)
    entitlements, denial = _require_subscriber(user)
    if denial is not None:
        return denial
    try:
        payload = _payload(request)
    except ValueError as exc:
        return error(str(exc), 400)

    target = str(payload.get("target") or "").strip()
    if not target.startswith(("http://", "https://")):
        return error("target must be an http(s) url", 400)
    try:
        hostname = urlsplit(target).hostname or target
    except ValueError:
        hostname = target
    authorized = bool(payload.get("authorized"))
    authorization_reference = str(payload.get("authorization_reference") or "").strip()[:255]
    label = str(payload.get("label") or "").strip()[:255]
    tags = payload.get("tags") or []
    if not isinstance(tags, list):
        return error("tags must be a list", 400)

    existing = user.assets.filter(hostname=hostname).first()
    if existing is not None:
        existing.target = target
        existing.label = label or existing.label
        existing.tags = list(tags) or existing.tags
        existing.authorized = authorized or existing.authorized
        existing.authorization_reference = authorization_reference or existing.authorization_reference
        existing.save()
        row = existing
    else:
        row = Asset.objects.create(
            owner=user,
            hostname=hostname,
            target=target,
            label=label,
            tags=list(tags),
            authorized=authorized,
            authorization_reference=authorization_reference,
        )

    audit.log_audit(
        "setting_changed",
        resource_type="asset",
        resource_id=str(row.id),
        actor=user,
        request=request,
        metadata={"hostname": hostname, "target": target},
    )
    return JsonResponse({"ok": True, "asset": row.to_public()}, status=201)


@require_POST
@require_same_origin
def asset_update(request, asset_id: int) -> JsonResponse:
    user = _current_user(request)
    if user is None:
        return error("sign in required", 401)
    row = user.assets.filter(pk=asset_id).first()
    if row is None:
        return error("asset not found", 404)
    try:
        payload = _payload(request)
    except ValueError as exc:
        return error(str(exc), 400)
    if "target" in payload:
        target = str(payload["target"] or "").strip()
        if not target.startswith(("http://", "https://")):
            return error("target must be an http(s) url", 400)
        row.target = target
    if "label" in payload:
        row.label = str(payload["label"] or "").strip()[:255]
    if "tags" in payload:
        tags = payload["tags"]
        if not isinstance(tags, list):
            return error("tags must be a list", 400)
        row.tags = list(tags)
    if "authorized" in payload:
        row.authorized = bool(payload["authorized"])
    if "authorization_reference" in payload:
        row.authorization_reference = str(payload["authorization_reference"] or "").strip()[:255]
    row.save()
    audit.log_audit(
        "setting_changed",
        resource_type="asset",
        resource_id=str(row.id),
        actor=user,
        request=request,
        metadata={"updated": True},
    )
    return JsonResponse({"ok": True, "asset": row.to_public()})


@require_POST
@require_same_origin
def asset_delete(request, asset_id: int) -> JsonResponse:
    user = _current_user(request)
    if user is None:
        return error("sign in required", 401)
    row = user.assets.filter(pk=asset_id).first()
    if row is None:
        return error("asset not found", 404)
    if row.programme_links.exists():
        return error("This site is part of a compliance programme. Remove it there first.", 409)
    hostname = row.hostname
    row.delete()
    audit.log_audit(
        "asset_deleted",
        resource_type="asset",
        resource_id=str(asset_id),
        actor=user,
        request=request,
        metadata={"hostname": hostname},
    )
    return JsonResponse({"ok": True})


def seed_asset_from_run(user, run) -> None:
    """Call after saving a run to keep the asset inventory fresh."""
    try:
        hostname = urlsplit(run.target).hostname or run.target
    except ValueError:
        hostname = run.target
    asset, created = Asset.objects.get_or_create(
        owner=user,
        hostname=hostname,
        defaults={
            "target": run.target,
            "last_scanned_at": run.created_at,
            "scan_count": 1,
            "latest_risk": run.risk,
            "latest_run": run,
        },
    )
    if not created:
        asset.target = run.target
        asset.scan_count = (asset.scan_count or 0) + 1
        asset.last_scanned_at = run.created_at
        asset.latest_risk = run.risk
        asset.latest_run = run
        asset.save(
            update_fields=[
                "target",
                "scan_count",
                "last_scanned_at",
                "latest_risk",
                "latest_run",
                "last_seen_at",
            ]
        )
