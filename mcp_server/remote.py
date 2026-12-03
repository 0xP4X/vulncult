from __future__ import annotations

import json
import logging
import os
import sys
from pathlib import Path

from asgiref.sync import sync_to_async
from django.http import HttpRequest
from starlette.types import ASGIApp, Receive, Scope, Send

ROOT = Path(__file__).resolve().parents[1]
SERVER_DIR = ROOT / "claude-plugin" / "server"
if str(SERVER_DIR) not in sys.path:
    sys.path.insert(0, str(SERVER_DIR))

from scanner.api_auth import ApiAuthError, authenticate_api_key  # noqa: E402
from vulncult_mcp import REQUEST_API_KEY, REQUEST_API_URL, SERVER  # noqa: E402

logger = logging.getLogger(__name__)


def _bearer_token(scope: Scope) -> str:
    for name, value in scope.get("headers", []):
        if name.lower() != b"authorization":
            continue
        text = value.decode("latin-1").strip()
        if text.lower().startswith("bearer "):
            return text[7:].strip()
    return ""


def _internal_url(scope: Scope) -> str:
    """Where tools call the API: VV_MCP_API_URL, else the public site URL.

    The public URL passes Django's allowed-host and HTTPS-redirect checks; a
    loopback URL would be redirected or refused in production.
    """
    override = os.environ.get("VV_MCP_API_URL", "").strip()
    if override:
        return override.rstrip("/")
    from django.conf import settings

    site = str(getattr(settings, "SITE_URL", "") or "").strip()
    if site:
        return site.rstrip("/")

    server = scope.get("server") or ("127.0.0.1", 8099)
    host = str(server[0] or "127.0.0.1")
    port = server[1] if len(server) > 1 else None
    if host in {"0.0.0.0", "::"}:
        host = "127.0.0.1"
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    return f"http://{host}:{port}" if port else f"http://{host}"


def _validate_key(token: str) -> None:
    request = HttpRequest()
    request.META["HTTP_AUTHORIZATION"] = f"Bearer {token}"
    authenticate_api_key(request, scope="reports")


async def _reject(
    send: Send,
    status: int,
    message: str,
    code: str,
    headers: dict[str, str] | None = None,
) -> None:
    body = json.dumps({"error": message, "code": code}).encode("utf-8")
    response_headers = [
        (b"content-type", b"application/json; charset=utf-8"),
        (b"content-length", str(len(body)).encode("ascii")),
        (b"cache-control", b"no-store"),
        (b"x-content-type-options", b"nosniff"),
    ]
    for name, value in (headers or {}).items():
        response_headers.append((name.lower().encode("latin-1"), value.encode("latin-1")))
    await send({"type": "http.response.start", "status": status, "headers": response_headers})
    await send({"type": "http.response.body", "body": body})


def _transport_security():
    """DNS-rebinding protection that accepts this deployment's own host names.

    Hosts come from Django's ALLOWED_HOSTS and origins from SITE_URL and
    CSRF_TRUSTED_ORIGINS, so the hosted endpoint answers on the production
    domain while other Host headers are refused.
    """
    from django.conf import settings
    from mcp.server.transport_security import TransportSecuritySettings

    names = [str(h).strip() for h in settings.ALLOWED_HOSTS if str(h).strip()]
    if "*" in names:
        return TransportSecuritySettings(enable_dns_rebinding_protection=False)
    hosts: list[str] = []
    for name in names:
        base = name.lstrip(".")
        hosts += [base, f"{base}:*"]
    origins = [str(o).rstrip("/") for o in [getattr(settings, "SITE_URL", ""), *getattr(settings, "CSRF_TRUSTED_ORIGINS", [])] if o]
    return TransportSecuritySettings(enable_dns_rebinding_protection=True, allowed_hosts=hosts, allowed_origins=origins)


def _build_mcp_app() -> ASGIApp:
    return SERVER.streamable_http_app(
        streamable_http_path="/mcp",
        stateless_http=True,
        json_response=False,
        transport_security=_transport_security(),
    )


class RemoteMcpApplication:
    def __init__(self, django_app: ASGIApp, mcp_app: ASGIApp | None = None) -> None:
        self.django_app = django_app
        self.mcp_app = mcp_app or _build_mcp_app()
        logger.info("remote MCP enabled at /mcp")

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "lifespan":
            await self.mcp_app(scope, receive, send)
            return

        if scope["type"] != "http" or scope.get("path") != "/mcp":
            await self.django_app(scope, receive, send)
            return

        token = _bearer_token(scope)
        if not token:
            await _reject(
                send,
                401,
                "API key required. Send it as Authorization: Bearer <key>.",
                "missing_api_key",
                {"WWW-Authenticate": 'Bearer realm="vulncult"'},
            )
            return

        try:
            await sync_to_async(_validate_key, thread_sensitive=True)(token)
        except ApiAuthError as exc:
            await _reject(send, exc.status, exc.message, exc.code, exc.headers)
            return
        except Exception:
            logger.exception("remote MCP key validation failed")
            await _reject(
                send,
                503,
                "Authentication is temporarily unavailable.",
                "auth_unavailable",
            )
            return

        key_token = REQUEST_API_KEY.set(token)
        url_token = REQUEST_API_URL.set(_internal_url(scope))
        try:
            await self.mcp_app(scope, receive, send)
        finally:
            REQUEST_API_URL.reset(url_token)
            REQUEST_API_KEY.reset(key_token)


def build_application(django_app: ASGIApp) -> ASGIApp:
    return RemoteMcpApplication(django_app, _build_mcp_app())
