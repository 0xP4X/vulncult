from __future__ import annotations

from typing import Any
from urllib.parse import parse_qs, unquote, urlsplit, urlunsplit


POSTGRES_SCHEMES = {"postgres", "postgresql"}
SQLITE_SCHEMES = {"sqlite", "sqlite3"}
LIBURL_SCHEMES = {"libsql"}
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


def libsql_config(url: str, auth_token: str, conn_max_age: int = 60) -> dict[str, Any]:
    """Build a DATABASES entry for a remote Turso/libSQL database.

    Uses the django-libsql-backend engine, which talks to Turso's HTTP REST
    API. The auth token may arrive via the URL (?authToken=...) or a separate
    value (VV_TURSO_AUTH_TOKEN); the URL form wins and the token is stripped
    from NAME so it never leaks into logs or error pages.
    """
    parsed = urlsplit(url)
    token = auth_token
    query = parse_qs(parsed.query)
    if query.get("authToken"):
        token = unquote(query["authToken"][-1])
    cleaned_query = "&".join(
        f"{key}={values[-1]}"
        for key, values in parse_qs(parsed.query, keep_blank_values=True).items()
        if key != "authToken"
    )
    cleaned = urlunsplit(
        (parsed.scheme, parsed.netloc, parsed.path, cleaned_query, "")
    )
    if not token:
        raise ValueError(
            "VV_DATABASE_URL libsql:// requires an auth token: append "
            "?authToken=... to the URL or set VV_TURSO_AUTH_TOKEN"
        )
    timeout = 30
    if query.get("timeout"):
        try:
            timeout = max(1, int(query["timeout"][-1]))
        except ValueError as exc:
            raise ValueError("VV_DATABASE_URL timeout must be an integer") from exc
    return {
        "ENGINE": "django_libsql",
        "NAME": cleaned,
        "AUTH_TOKEN": token,
        "CONN_MAX_AGE": max(0, int(conn_max_age)),
        "CONN_HEALTH_CHECKS": True,
        "OPTIONS": {"timeout": timeout},
    }


def database_config(
    database_url: str,
    sqlite_path: str,
    conn_max_age: int = 60,
    turso_auth_token: str = "",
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
            "OPTIONS": options,
        }
    if scheme in SQLITE_SCHEMES:
        path = unquote(parsed.path)
        if parsed.netloc:
            path = f"//{parsed.netloc}{path}"
        return sqlite_config(path or sqlite_path)
    if scheme in LIBURL_SCHEMES:
        return libsql_config(url, turso_auth_token, conn_max_age)
    raise ValueError(
        "VV_DATABASE_URL must start with postgres://, postgresql://, "
        "sqlite://, sqlite3://, or libsql://"
    )
