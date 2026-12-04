"""Dashboard endpoints for exposure alerts (session auth; users see only their own alerts)."""
from __future__ import annotations

from django.http import HttpRequest, JsonResponse
from django.utils import timezone
from django.views.decorators.http import require_POST, require_safe

from scanner.models import ExposureAlert
from scanner.views import error, require_same_origin

MAX_ALERTS = 200


def _public(alert: ExposureAlert) -> dict:
    advisory = alert.advisory
    return {
        "id": alert.id,
        "cve_id": advisory.cve_id,
        "title": advisory.title,
        "hostname": alert.hostname,
        "reason": alert.reason,
        "known_exploited": advisory.known_exploited,
        "epss": advisory.epss_score or None,
        "run_id": alert.run_id,
        "created_at": alert.created_at.isoformat(),
        "read": alert.read_at is not None,
        "read_at": alert.read_at.isoformat() if alert.read_at else None,
    }


@require_safe
def alerts_list(request: HttpRequest) -> JsonResponse:
    if not request.user.is_authenticated:
        return error("sign in required", 401)
    mine = ExposureAlert.objects.filter(owner=request.user)
    rows = mine.select_related("advisory").order_by("-created_at", "-id")[:MAX_ALERTS]
    return JsonResponse({
        "alerts": [_public(a) for a in rows],
        "unread": mine.filter(read_at__isnull=True).count(),
    })


@require_POST
@require_same_origin
def alert_mark_read(request: HttpRequest, alert_id: int) -> JsonResponse:
    if not request.user.is_authenticated:
        return error("sign in required", 401)
    alert = (ExposureAlert.objects.select_related("advisory")
             .filter(pk=alert_id, owner=request.user).first())
    if alert is None:
        return error("alert not found", 404)
    if alert.read_at is None:
        alert.read_at = timezone.now()
        alert.save(update_fields=["read_at"])
    return JsonResponse({"alert": _public(alert)})
