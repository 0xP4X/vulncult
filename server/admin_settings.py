from __future__ import annotations

import os

from .settings import *  # noqa: F401,F403

ROOT_URLCONF = "server.admin_urls"
SESSION_COOKIE_NAME = os.environ.get("VV_ADMIN_SESSION_COOKIE_NAME", "admin_sessionid")
SESSION_COOKIE_PATH = "/admin"
CSRF_COOKIE_NAME = os.environ.get("VV_ADMIN_CSRF_COOKIE_NAME", "admin_csrftoken")
CSRF_COOKIE_PATH = "/admin"
