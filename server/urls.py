from __future__ import annotations

from pathlib import Path

from django.conf import settings
from django.contrib import admin
from django.urls import include, path, re_path
from django.views.generic import RedirectView
from django.views.static import serve as static_serve

from django.http import HttpResponseNotFound

from scanner import views
from scanner.admin_chat import ops_chat, ops_chat_messages
from scanner.admin_site import admin_site

ADMIN_STATIC_ROOT = Path(admin.__file__).resolve().parent / "static" / "admin"
CUSTOM_ADMIN_STATIC_ROOT = settings.BASE_DIR / "static" / "admin"

admin_patterns = [
    path("admin/ops-chat/", admin_site.admin_view(ops_chat), name="admin-ops-chat"),
    path(
        "admin/ops-chat/messages/",
        admin_site.admin_view(ops_chat_messages),
        name="admin-ops-chat-messages",
    ),
    path("admin/", admin_site.urls),
    path("admin", RedirectView.as_view(url="/admin/", permanent=False), name="admin-redirect"),
    re_path(
        r"^static/admin/(?P<path>vulncult-(?:admin\.css|chat\.js))$",
        static_serve,
        {"document_root": CUSTOM_ADMIN_STATIC_ROOT},
        name="admin-custom-asset",
    ),
    re_path(
        r"^static/admin/phosphor/(?P<path>[A-Za-z0-9._-]+)$",
        static_serve,
        {"document_root": CUSTOM_ADMIN_STATIC_ROOT / "phosphor"},
        name="admin-phosphor-asset",
    ),
    re_path(
        r"^static/admin/fonts/(?P<path>[A-Za-z0-9._-]+\.woff2)$",
        static_serve,
        {"document_root": CUSTOM_ADMIN_STATIC_ROOT / "fonts"},
        name="admin-font-asset",
    ),
    re_path(
        r"^static/admin/(?P<path>.*)$",
        static_serve,
        {"document_root": ADMIN_STATIC_ROOT},
        name="admin-static",
    ),
]

public_patterns = [
    path("api/", include("scanner.urls")),
    path("api/<path:path>", views.api_not_found, name="api-not-found"),
    path(".well-known/security.txt", views.security_txt, name="security-txt"),
    path("robots.txt", views.robots_txt, name="robots-txt"),
    re_path(r"^favicon\.ico$", views.favicon, name="favicon"),
    re_path(r"^static/spa/(?P<asset>.+)$", views.spa_asset, name="spa-asset"),
    re_path(r"^(?P<path>.*)$", views.spa_index, name="spa-index"),
]

# Shared probe. Both apps keep this so a deploy can check the process
# without exposing the other surface's UI.
health_patterns = [
    path("api/health", views.health, name="health"),
    path("api/health/", views.health, name="health-slash"),
]


def _surface_not_found(request, path: str = ""):
    response = HttpResponseNotFound("Not found", content_type="text/plain; charset=utf-8")
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["X-Robots-Tag"] = "noindex, nofollow"
    response.headers["Cache-Control"] = "no-store"
    return response


# Catch-all for the admin app. Anything that is not an admin route or the
# health probe is a hard 404 — the customer SPA is not mounted here at all.
admin_fallback = [
    re_path(r"^(?P<path>.*)$", _surface_not_found, name="admin-surface-not-found"),
]

if settings.SURFACE == "site":
    urlpatterns = public_patterns
elif settings.SURFACE == "admin":
    urlpatterns = admin_patterns + health_patterns + admin_fallback
else:
    urlpatterns = admin_patterns + public_patterns
