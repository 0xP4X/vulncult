from __future__ import annotations

from pathlib import Path

from django.conf import settings
from django.contrib import admin
from django.urls import include, path, re_path
from django.views.generic import RedirectView
from django.views.static import serve as static_serve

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

urlpatterns = public_patterns if settings.SURFACE == "site" else admin_patterns + public_patterns
