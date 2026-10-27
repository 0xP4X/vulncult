from __future__ import annotations

import logging
import time
from datetime import timedelta

from django.http import HttpRequest, JsonResponse
from django.utils import timezone

from scanner.entitlements import has_api_access
from scanner.models import ApiKey, ApiRequest

logger = logging.getLogger(__name__)


class ApiAuthError(Exception):
    def __init__(
        self,
        message: str,
        status: int = 401,
        code: str = "invalid_api_key",
        headers: dict[str, str] | None = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.status = status
        self.code = code
        self.headers = headers or {}


def api_key_from_request(request: HttpRequest) -> str:
    value = request.META.get("HTTP_AUTHORIZATION", "").strip()
    if value.lower().startswith("bearer "):
        return value[7:].strip()
    return request.META.get("HTTP_X_API_KEY", "").strip()


def authenticate_api_key(request: HttpRequest, *, scope: str = "assess") -> ApiKey:
    raw = api_key_from_request(request)
    if not raw:
        raise ApiAuthError(
            "API key required. Send it as Authorization: Bearer <key>.",
            401,
            "missing_api_key",
            {"WWW-Authenticate": "Bearer"},
        )
    if len(raw) > 200:
        raise ApiAuthError("Invalid API key.", 401, "invalid_api_key")

    key = (
        ApiKey.objects.select_related("user")
        .filter(key_hash=ApiKey.hash_key(raw))
        .first()
    )
    if key is None or not key.is_usable or not key.user.is_active:
        raise ApiAuthError("Invalid or revoked API key.", 401, "invalid_api_key")

    if not has_api_access(key.user):
        raise ApiAuthError(
            "An active subscription is required to use API keys.",
            403,
            "subscription_required",
        )

    if scope not in (key.scopes or []):
        raise ApiAuthError(
            "This key does not have the required scope.",
            403,
            "insufficient_scope",
        )

    used = key.usage_this_month()
    if key.monthly_limit and used >= key.monthly_limit:
        now = timezone.now()
        reset = (now.replace(day=1) + timedelta(days=32)).replace(
            day=1, hour=0, minute=0, second=0, microsecond=0
        )
        retry = max(1, int((reset - now).total_seconds()))
        raise ApiAuthError(
            "Monthly API quota reached.",
            429,
            "quota_exceeded",
            {"Retry-After": str(retry)},
        )

    now = timezone.now()
    if key.last_used_at is None or now - key.last_used_at > timedelta(seconds=60):
        ApiKey.objects.filter(pk=key.pk).update(last_used_at=now)
        key.last_used_at = now
    return key


def auth_error_response(exc: ApiAuthError) -> JsonResponse:
    response = JsonResponse({"error": exc.message, "code": exc.code}, status=exc.status)
    for header, value in exc.headers.items():
        response[header] = value
    return response


def record_api_request(
    key: ApiKey,
    request: HttpRequest,
    *,
    status_code: int,
    duration_ms: int = 0,
    run=None,
) -> None:
    try:
        ApiRequest.objects.create(
            key=key,
            run=run,
            method=request.method[:8],
            path=request.path[:512],
            status_code=status_code,
            duration_ms=max(0, duration_ms),
        )
    except Exception:
        logger.exception("could not record API usage for key %s", key.prefix)
