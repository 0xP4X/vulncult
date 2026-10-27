from __future__ import annotations

import time
import uuid

from django.conf import settings
from django.core.cache import cache
from django.http import HttpRequest, HttpResponse, HttpResponseNotFound, JsonResponse
from django.shortcuts import redirect


class RequestIDMiddleware:
    """Attach a stable request ID to every response for tracing and support."""

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request: HttpRequest) -> HttpResponse:
        incoming = request.META.get("HTTP_X_REQUEST_ID", "").strip()
        if incoming and len(incoming) <= 128:
            request_id = incoming
        else:
            request_id = uuid.uuid4().hex
        request.vv_request_id = request_id
        response = self.get_response(request)
        response.headers["X-Request-ID"] = request_id
        return response


class RequestBodyLimitMiddleware:
    """Reject oversized JSON API bodies before reading them."""

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request: HttpRequest) -> HttpResponse:
        if request.path.startswith("/api/"):
            try:
                length = int(request.META.get("CONTENT_LENGTH") or 0)
            except ValueError:
                length = 0
            if length > settings.MAX_REQUEST_BYTES:
                return JsonResponse(
                    {"error": "request body is too large"},
                    status=413,
                )
            if request.method not in {"GET", "HEAD", "OPTIONS"}:
                content_type = (request.content_type or "").lower()
                if length and content_type != "application/json":
                    return JsonResponse(
                        {"error": "content type must be application/json"},
                        status=415,
                    )
        return self.get_response(request)


class PortalSeparationMiddleware:
    """Keep customer accounts out of Control and staff accounts out of the portal."""

    CUSTOMER_API_PATHS = ("/api/account", "/api/checkout")

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request: HttpRequest) -> HttpResponse:
        user = getattr(request, "user", None)
        authenticated = bool(user is not None and user.is_authenticated)
        staff = bool(authenticated and user.is_staff)
        is_control = request.path == "/admin" or request.path.startswith("/admin/")

        if (
            is_control
            and authenticated
            and not staff
            and not request.path.startswith("/admin/login/")
        ):
            return redirect("/account?notice=staff-only")
        if staff and request.path == "/account":
            return redirect("/admin/")
        if staff and any(
            request.path == path or request.path.startswith(f"{path}/")
            for path in self.CUSTOMER_API_PATHS
        ):
            return JsonResponse(
                {
                    "error": "staff accounts use VulnCult Control",
                    "code": "staff_account",
                },
                status=403,
            )
        return self.get_response(request)


def _is_admin_path(path: str) -> bool:
    return (
        path == "/admin"
        or path.startswith("/admin/")
        or path.startswith("/static/admin/")
    )


def _harden_surface_response(response: HttpResponse) -> HttpResponse:
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["X-Robots-Tag"] = "noindex, nofollow"
    response.headers["Cache-Control"] = "no-store"
    return response


class SurfaceGuardMiddleware:
    """Keep the customer site and operator console on separate entrypoints."""

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request: HttpRequest) -> HttpResponse:
        surface = getattr(settings, "SURFACE", "combined")
        admin_path = _is_admin_path(request.path)
        if surface == "site" and admin_path:
            return _harden_surface_response(
                HttpResponseNotFound("Not found", content_type="text/plain; charset=utf-8")
            )
        if surface == "admin":
            if request.path in {"", "/"}:
                return _harden_surface_response(redirect("/admin/"))
            if not admin_path:
                return _harden_surface_response(
                    HttpResponseNotFound("Not found", content_type="text/plain; charset=utf-8")
                )
        return self.get_response(request)


class AdminLoginThrottleMiddleware:
    """Slow down credential stuffing against the Django admin login."""

    LIMIT = 8
    WINDOW = 600
    CACHE_PREFIX = "vv-admin-login:"

    def __init__(self, get_response):
        self.get_response = get_response

    def _key(self, request: HttpRequest) -> str:
        remote = request.META.get("REMOTE_ADDR") or "unknown"
        return f"{self.CACHE_PREFIX}{remote}"

    def __call__(self, request: HttpRequest) -> HttpResponse:
        if request.method == "POST" and request.path == "/admin/login/":
            key = self._key(request)
            state = cache.get(key) or {"count": 0, "started": time.time()}
            if time.time() - state["started"] > self.WINDOW:
                state = {"count": 0, "started": time.time()}
            if state["count"] >= self.LIMIT:
                retry_after = max(1, int(self.WINDOW - (time.time() - state["started"])))
                response = HttpResponse(
                    "Too many sign-in attempts. Wait before trying again.",
                    status=429,
                    content_type="text/plain; charset=utf-8",
                )
                response["Retry-After"] = str(retry_after)
                return response

            response = self.get_response(request)
            if response.status_code in {301, 302}:
                cache.delete(key)
            elif response.status_code in {200, 401, 403}:
                state["count"] += 1
                cache.set(key, state, self.WINDOW)
            return response

        return self.get_response(request)


class SecurityHeadersMiddleware:
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request: HttpRequest) -> HttpResponse:
        request.get_host()
        response = self.get_response(request)
        is_admin = request.path.startswith("/admin/")
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "same-origin" if is_admin else "no-referrer"
        response.headers["Permissions-Policy"] = (
            "camera=(), microphone=(), geolocation=(), payment=(), usb=(), "
            "interest-cohort=()"
        )
        response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
        response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
        response.headers["X-Permitted-Cross-Domain-Policies"] = "none"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "style-src 'self' 'unsafe-inline'; "
            "font-src 'self' data:; "
            "script-src 'self'; "
            "img-src 'self' data:; "
            "connect-src 'self'; "
            "manifest-src 'self'; "
            "object-src 'none'; "
            "base-uri 'none'; "
            "form-action 'self'; "
            "frame-ancestors 'none'"
        )
        if is_admin or request.path.startswith(("/runs/", "/api/runs/")):
            response.headers["X-Robots-Tag"] = "noindex, nofollow"
        if request.is_secure() and settings.SECURE_HSTS_SECONDS:
            hsts = f"max-age={settings.SECURE_HSTS_SECONDS}"
            if settings.SECURE_HSTS_INCLUDE_SUBDOMAINS:
                hsts += "; includeSubDomains"
            if settings.SECURE_HSTS_PRELOAD:
                hsts += "; preload"
            response.headers["Strict-Transport-Security"] = hsts

        if request.path.startswith("/static/spa/assets/"):
            response.headers["Cache-Control"] = "public, max-age=31536000, immutable"
        elif request.path.startswith("/api/") and request.method not in {"GET", "HEAD"}:
            response.headers["Cache-Control"] = "no-store"
        elif not request.path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-cache"
        return response
