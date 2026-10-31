from __future__ import annotations

import logging
import os

surface = os.environ.get("VV_SURFACE", "site").strip().lower() or "site"
if surface not in {"site", "admin", "combined"}:
    raise RuntimeError("VV_SURFACE must be site, admin, or combined")
os.environ["VV_SURFACE"] = surface
if surface == "admin":
    os.environ["DJANGO_SETTINGS_MODULE"] = "server.admin_settings"
else:
    os.environ.setdefault("DJANGO_SETTINGS_MODULE", "server.settings")

from django.core.asgi import get_asgi_application  # noqa: E402

django_application = get_asgi_application()
application = django_application

if surface != "admin" and os.environ.get("VV_MCP_REMOTE") == "1":
    try:
        from mcp_server.remote import build_application
    except ModuleNotFoundError as exc:
        if not (exc.name or "").startswith("mcp"):
            raise
        logging.getLogger(__name__).warning(
            "VV_MCP_REMOTE is enabled but the MCP SDK is not installed"
        )
    else:
        application = build_application(django_application)

# Mount FastAPI agent API if not admin surface
if surface != "admin":
    try:
        from agent.api import router as agent_router
        from fastapi import FastAPI

        agent_app = FastAPI(title="Verification Agent API")
        agent_app.include_router(agent_router)

        # Mount at /api/v1/agent
        from starlette.routing import Mount
        application = Mount("/api/v1/agent", app=agent_app, name="agent-api")
    except ImportError:
        logging.getLogger(__name__).warning("FastAPI agent API not available")
