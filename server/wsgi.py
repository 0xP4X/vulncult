from __future__ import annotations

import os

surface = os.environ.get("VV_SURFACE", "site").strip().lower() or "site"
if surface not in {"site", "admin", "combined"}:
    raise RuntimeError("VV_SURFACE must be site, admin, or combined")
os.environ["VV_SURFACE"] = surface
if surface == "admin":
    os.environ["DJANGO_SETTINGS_MODULE"] = "server.admin_settings"
else:
    os.environ.setdefault("DJANGO_SETTINGS_MODULE", "server.settings")

from django.core.wsgi import get_wsgi_application  # noqa: E402

application = get_wsgi_application()
