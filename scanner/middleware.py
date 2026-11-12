from __future__ import annotations

import logging
import time
import uuid

from django.conf import settings
from django.core.cache import cache
from django.http import HttpRequest, HttpResponse, HttpResponseNotFound, JsonResponse
from django.shortcuts import redirect


logger = logging.getLogger(__name__)


class RequestIDFilter(logging.Filter):
    """Add request ID to log records from thread-local storage."""

    def filter(self, record: logging.LogRecord) -> bool:
        import threading
        request_id = getattr(threading.current_thread(), "vv_request_id", None)
        if request_id is None:
            record.request_id = "-"
        else:
            record.request_id = request_id
        return True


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
        # Add to thread-local for logging
        import threading
        if not hasattr(threading.current_thread(), "vv_request_id"):
            threading.current_thread().vv_request_id = request_id
        else:
            threading.current_thread().vv_request_id = request_id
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
        # Allow health checks on site surface, but block on admin surface
        if request.path == "/api/health" or request.path == "/api/health/":
            if surface == "admin":
                return _harden_surface_response(
                    HttpResponseNotFound("Not found", content_type="text/plain; charset=utf-8")
                )
            return self.get_response(request)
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

    def _cache_get(self, key: str):
        """Safely get from cache, returning None on any Redis error."""
        try:
            return cache.get(key)
        except Exception:
            # Redis unavailable — skip throttling rather than 500
            return None

    def _cache_set(self, key: str, value: dict, timeout: int) -> bool:
        """Safely set in cache, returning False on any Redis error."""
        try:
            cache.set(key, value, timeout)
            return True
        except Exception:
            return False

    def _cache_delete(self, key: str) -> bool:
        """Safely delete from cache, returning False on any Redis error."""
        try:
            cache.delete(key)
            return True
        except Exception:
            return False

    def __call__(self, request: HttpRequest) -> HttpResponse:
        if request.method == "POST" and request.path == "/admin/login/":
            key = self._key(request)
            state = self._cache_get(key) or {"count": 0, "started": time.time()}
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
                self._cache_delete(key)
            elif response.status_code in {200, 401, 403}:
                state["count"] += 1
                self._cache_set(key, state, self.WINDOW)
            return response

        return self.get_response(request)


import secrets


class CSPNonceMiddleware:
    """Generate CSP nonce early so views can inject it into templates."""

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request: HttpRequest) -> HttpResponse:
        # Generate nonce for CSP
        request.csp_nonce = secrets.token_urlsafe(16)
        return self.get_response(request)


class SecurityHeadersMiddleware:
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request: HttpRequest) -> HttpResponse:
        request.get_host()
        response = self.get_response(request)
        is_admin = request.path.startswith("/admin/")

        # Remove Server header (Fly.io adds it, we don't need to expose version)
        if "Server" in response.headers:
            del response.headers["Server"]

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

        # Content-Security-Policy with report-uri if configured.
        # Scripts are the high-risk vector: nonce-protected, no unsafe-inline.
        # Styles are low-risk: inline style attributes are permitted so that
        # dynamic React styles (progress widths, SVG attributes) do not trip
        # CSP. External stylesheets remain same-origin only.
        nonce = getattr(request, "csp_nonce", None)
        csp = (
            "default-src 'self'; "
            "style-src 'self' 'unsafe-inline'; "
            "font-src 'self' data:; "
        )
        if nonce:
            csp += f"script-src 'self' 'nonce-{nonce}'; "
        else:
            csp += "script-src 'self'; "
        csp += (
            "img-src 'self' data:; "
            "connect-src 'self'; "
            "manifest-src 'self'; "
            "object-src 'none'; "
            "base-uri 'none'; "
            "form-action 'self'; "
            "frame-ancestors 'none'"
        )
        csp_report_uri = getattr(settings, "CSP_REPORT_URI", None)
        if csp_report_uri:
            csp += f"; report-uri {csp_report_uri}"
        response.headers["Content-Security-Policy"] = csp

        # Expect-CT for Certificate Transparency
        if request.is_secure() and getattr(settings, "SECURE_EXPECT_CT", False):
            response.headers["Expect-CT"] = 'max-age=86400, enforce, report-uri="https://vulncult.report-uri.com/r/d/ct/enforce"'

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


class AdminIPAllowlistMiddleware:
    """Restrict admin access to allowed IP addresses/CIDRs."""

    def __init__(self, get_response):
        self.get_response = get_response
        self.allowed_ips = self._parse_allowed_ips()

    def _parse_allowed_ips(self) -> list[str]:
        """Parse VV_ALLOWED_ADMIN_IPS from settings."""
        from django.conf import settings
        raw = getattr(settings, "ALLOWED_ADMIN_IPS", "")
        if not raw:
            return []
        return [ip.strip() for ip in raw.split(",") if ip.strip()]

    def _get_client_ip(self, request: HttpRequest) -> str:
        xff = request.META.get("HTTP_X_FORWARDED_FOR")
        if xff:
            return xff.split(",")[0].strip()
        return request.META.get("REMOTE_ADDR", "unknown")

    def _ip_matches(self, client_ip: str, allowed: str) -> bool:
        """Check if client IP matches allowed IP or CIDR."""
        # Allow wildcard for all IPs
        if allowed == "*":
            return True
        import ipaddress
        try:
            client = ipaddress.ip_address(client_ip)
            if "/" in allowed:
                network = ipaddress.ip_network(allowed, strict=False)
                return client in network
            return client == ipaddress.ip_address(allowed)
        except ValueError:
            return False

    def __call__(self, request: HttpRequest) -> HttpResponse:
        # Only enforce on admin paths
        if not request.path.startswith("/admin/"):
            return self.get_response(request)

        # Skip if no allowlist configured (fail-open for safety during setup)
        if not self.allowed_ips:
            return self.get_response(request)

        client_ip = self._get_client_ip(request)
        for allowed in self.allowed_ips:
            if self._ip_matches(client_ip, allowed):
                return self.get_response(request)

        logger.warning("Admin access denied for IP: %s", client_ip)
        return HttpResponseNotFound("Not found", content_type="text/plain; charset=utf-8")


class SecurityTxtMiddleware:
    """Serve security.txt for responsible disclosure."""

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request: HttpRequest) -> HttpResponse:
        if request.path in {"/.well-known/security.txt", "/security.txt"}:
            from django.conf import settings
            if not getattr(settings, "SECURITY_TXT_ENABLED", True):
                return HttpResponseNotFound("Not found")

            from datetime import datetime, timezone as dt_timezone
            expires = datetime(2027, 10, 23, 0, 0, 0, tzinfo=dt_timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")[:-3] + "Z"

            content = [
                "Contact: mailto:security@vulncult.com",
                "Encryption: https://vulncult.com/.well-known/pgp-key.txt",
                "Acknowledgments: https://vulncult.com/legal/security#acknowledgments",
                "Preferred-Languages: en",
                "Canonical: https://vulncult.com/.well-known/security.txt",
                "Policy: https://vulncult.com/legal/security",
                "Hiring: https://vulncult.com/careers",
                f"Expires: {expires}",
            ]
            return HttpResponse("\n".join(content), content_type="text/plain; charset=utf-8")
        return self.get_response(request)
