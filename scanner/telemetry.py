from __future__ import annotations

import hashlib
import logging
import re
import secrets
import time
from urllib.parse import urlsplit

from django.conf import settings
from django.http import HttpRequest, HttpResponse
from .models import TrafficEvent

logger = logging.getLogger(__name__)

VISITOR_COOKIE = "vv_vid"
VISITOR_MAX_AGE = 60 * 60 * 24 * 365
BOT_MARKERS = (
    "bot",
    "crawler",
    "spider",
    "slurp",
    "preview",
    "headless",
    "python-requests",
    "curl/",
    "wget/",
    "uptime",
    "monitor",
    "pingdom",
)
VISITOR_RE = re.compile(r"^[A-Za-z0-9_-]{16,64}$")


def is_bot(user_agent: str) -> bool:
    value = (user_agent or "").lower()
    return any(marker in value for marker in BOT_MARKERS)


def visitor_value(request: HttpRequest) -> tuple[str, bool]:
    current = request.COOKIES.get(VISITOR_COOKIE, "")
    if VISITOR_RE.fullmatch(current):
        return current, False
    return secrets_token(), True


def secrets_token() -> str:
    return secrets.token_urlsafe(24)


def visitor_hash(value: str) -> str:
    payload = f"{settings.SECRET_KEY}:{value}".encode("utf-8", "ignore")
    return hashlib.sha256(payload).hexdigest()[:32]


def referrer_host(request: HttpRequest) -> str:
    raw = request.META.get("HTTP_REFERER", "")
    if not raw:
        return ""
    try:
        host = urlsplit(raw).hostname or ""
    except ValueError:
        return ""
    host = host.lower().lstrip(".")
    if not host:
        return ""
    request_host = (request.get_host() or "").split(":")[0].lower().strip("[]")
    if host in {request_host, f"www.{request_host}"}:
        return "internal"
    return host[:255]


def analytics_allowed(request: HttpRequest) -> bool:
    if not settings.ANALYTICS_ENABLED:
        return False
    if settings.ANALYTICS_REQUIRE_CONSENT:
        return request.COOKIES.get("vv_consent") == "analytics"
    return True


def should_track(request: HttpRequest) -> bool:
    path = request.path
    if path.startswith(("/admin", "/static/", "/favicon")):
        return False
    if path in {"/api/health", "/api/consent"}:
        return False
    if request.method in {"OPTIONS", "HEAD"}:
        return False
    return True


def record_event(
    *,
    kind: str,
    event_name: str = "",
    path: str = "",
    method: str = "POST",
    status_code: int | None = None,
    duration_ms: int | None = None,
    visitor: str = "",
    referrer: str = "",
    user_agent: str = "",
    label: str = "",
    metadata: dict | None = None,
) -> TrafficEvent | None:
    if not settings.ANALYTICS_ENABLED:
        return None
    try:
        return TrafficEvent.objects.create(
            kind=kind,
            event_name=event_name[:64],
            path=path[:512],
            method=method[:8],
            status_code=status_code,
            duration_ms=duration_ms,
            referrer_host=referrer[:255],
            user_agent=user_agent[:255],
            visitor_hash=visitor[:64],
            is_bot=is_bot(user_agent),
            label=label[:255],
            metadata=metadata or {},
        )
    except Exception as exc:
        # Log but don't crash - telemetry must never block the user journey
        logger.warning("telemetry record failed: %s", exc)
        return None


class TrafficMiddleware:
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request: HttpRequest) -> HttpResponse:
        allowed = analytics_allowed(request)
        started = time.perf_counter()
        raw_visitor = ""
        is_new = False
        if allowed:
            raw_visitor, is_new = visitor_value(request)
            request.vv_visitor_hash = visitor_hash(raw_visitor)
        else:
            request.vv_visitor_hash = ""

        response = self.get_response(request)

        if not allowed or not should_track(request):
            return response

        duration_ms = max(0, round((time.perf_counter() - started) * 1000))
        path = request.path
        kind = TrafficEvent.Kind.API if path.startswith("/api/") else TrafficEvent.Kind.PAGE
        record_event(
            kind=kind,
            path=path,
            method=request.method,
            status_code=response.status_code,
            duration_ms=duration_ms,
            visitor=request.vv_visitor_hash,
            referrer=referrer_host(request),
            user_agent=request.META.get("HTTP_USER_AGENT", ""),
            metadata={"query_keys": sorted(request.GET.keys())[:10]},
        )

        if is_new:
            response.set_cookie(
                VISITOR_COOKIE,
                raw_visitor,
                max_age=VISITOR_MAX_AGE,
                httponly=True,
                samesite="Lax",
                secure=request.is_secure(),
            )
        return response
