from __future__ import annotations

from typing import Any
from urllib.parse import parse_qs, unquote, urlsplit


POSTGRES_SCHEMES = {"postgres", "postgresql"}
SQLITE_SCHEMES = {"sqlite", "sqlite3"}
POSTGRES_OPTIONS = {
    "application_name",
    "connect_timeout",
    "options",
    "sslcert",
    "sslkey",
    "sslmode",
    "sslrootcert",
}


def sqlite_config(path: str) -> dict[str, Any]:
    return {
        "ENGINE": "django.db.backends.sqlite3",
        "NAME": str(path),
        "OPTIONS": {"timeout": 20},
    }


def database_config(
    database_url: str,
    sqlite_path: str,
    conn_max_age: int = 60,
) -> dict[str, Any]:
    url = (database_url or "").strip()
    if not url:
        return sqlite_config(sqlite_path)

    parsed = urlsplit(url)
    if parsed.fragment:
        raise ValueError("VV_DATABASE_URL must not include a fragment")

    scheme = parsed.scheme.lower()
    if scheme in POSTGRES_SCHEMES:
        try:
            port = str(parsed.port or "")
        except ValueError as exc:
            raise ValueError("VV_DATABASE_URL has an invalid port") from exc
        options = {
            key: values[-1]
            for key, values in parse_qs(parsed.query).items()
            if key in POSTGRES_OPTIONS and values
        }
        return {
            "ENGINE": "django.db.backends.postgresql",
            "NAME": unquote(parsed.path.lstrip("/")) or "vulncult",
            "USER": unquote(parsed.username or ""),
            "PASSWORD": unquote(parsed.password or ""),
            "HOST": parsed.hostname or "",
            "PORT": port,
            "CONN_MAX_AGE": max(0, int(conn_max_age)),
            "CONN_HEALTH_CHECKS": True,
            # Connection poolers in transaction mode (e.g. a hosted Postgres pooler)
            # can't keep a server-side cursor alive across statements, so
            # QuerySet.iterator() must fetch client-side.
            "DISABLE_SERVER_SIDE_CURSORS": True,
            "OPTIONS": options,
        }

    if scheme in SQLITE_SCHEMES:
        path = unquote(parsed.path)
        if parsed.netloc and parsed.netloc != "localhost":
            path = f"//{parsed.netloc}{path}"
        elif path.startswith("//"):
            path = path[1:]
        return sqlite_config(path or sqlite_path)

    raise ValueError(
        "VV_DATABASE_URL must start with postgres://, postgresql://, "
        "sqlite://, or sqlite3://"
    )
