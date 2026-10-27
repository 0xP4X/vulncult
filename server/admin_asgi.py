from __future__ import annotations

import os

os.environ["VV_SURFACE"] = "admin"

from server.asgi import application  # noqa: E402,F401
