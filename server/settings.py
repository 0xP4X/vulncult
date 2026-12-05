from __future__ import annotations

import logging.config
import os
import secrets
from pathlib import Path

from django.core.exceptions import ImproperlyConfigured

# Set up environment variables for database connection
os.environ.setdefault("VV_DATABASE_URL", "")


BASE_DIR = Path(__file__).resolve().parent.parent

from server.database import database_config
from server.env import load_env_file

load_env_file(BASE_DIR / ".env")


def env_bool(name: str, default: bool = False) -> bool:
    value = os.environ.get(name, "").strip().lower()
    if not value:
        return default
    return value in {"1", "true", "yes", "on"}


def env_int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, str(default)))
    except ValueError:
        return default


def env_list(name: str, default: tuple[str, ...]) -> list[str]:
    raw = os.environ.get(name, "")
    values = [item.strip() for item in raw.split(",") if item.strip()]
    return values or list(default)


def env_str(name: str, default: str = "") -> str:
    return os.environ.get(name, default).strip()


ENVIRONMENT = os.environ.get("VV_ENV", "development").strip().lower() or "development"
SECRET_KEY = os.environ.get("VV_SECRET_KEY") or secrets.token_urlsafe(50)
if ENVIRONMENT == "production" and not os.environ.get("VV_SECRET_KEY"):
    raise ImproperlyConfigured("VV_SECRET_KEY is required when VV_ENV=production")
DEBUG = env_bool("VV_DEBUG", False)
if ENVIRONMENT == "production" and DEBUG:
    raise ImproperlyConfigured("VV_DEBUG cannot be enabled when VV_ENV=production")
SURFACE = os.environ.get("VV_SURFACE", "combined").strip().lower() or "combined"
if SURFACE not in {"site", "admin", "combined"}:
    raise ImproperlyConfigured("VV_SURFACE must be site, admin, or combined")
ALLOWED_HOSTS = env_list("VV_ALLOWED_HOSTS", ("127.0.0.1", "localhost", "[::1]"))
if ENVIRONMENT == "test" or os.environ.get("PYTEST_CURRENT_TEST"):
    ALLOWED_HOSTS = list(ALLOWED_HOSTS) + ["testserver"]

INSTALLED_APPS = [
    "django.contrib.admin",
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "django.contrib.sessions",
    "django.contrib.messages",
    "django.contrib.staticfiles",
    "django.contrib.humanize",
    "scanner",
]

AUTH_PASSWORD_VALIDATORS = [
    {"NAME": "django.contrib.auth.password_validation.UserAttributeSimilarityValidator"},
    {
        "NAME": "django.contrib.auth.password_validation.MinimumLengthValidator",
        "OPTIONS": {"min_length": 12},
    },
    {"NAME": "django.contrib.auth.password_validation.CommonPasswordValidator"},
    {"NAME": "django.contrib.auth.password_validation.NumericPasswordValidator"},
]

MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "scanner.middleware.RequestIDMiddleware",
    "scanner.middleware.CSPNonceMiddleware",         # Generate CSP nonce early
    "scanner.middleware.PortalSeparationMiddleware",
    "django.contrib.messages.middleware.MessageMiddleware",
    "django.middleware.clickjacking.XFrameOptionsMiddleware",
    "scanner.middleware.SurfaceGuardMiddleware",
    "scanner.middleware.RequestBodyLimitMiddleware",
    "scanner.middleware.AdminLoginThrottleMiddleware",
    "scanner.middleware.AdminIPAllowlistMiddleware",  # IP allowlist for admin
    "scanner.middleware.SecurityTxtMiddleware",       # security.txt endpoint
    "scanner.telemetry.TrafficMiddleware",
    "scanner.middleware.SecurityHeadersMiddleware",
    "scanner.performance.PerformanceMiddleware",
]

TEMPLATES = [
    {
        "BACKEND": "django.template.backends.django.DjangoTemplates",
        "DIRS": [BASE_DIR / "templates"],
        "APP_DIRS": True,
        "OPTIONS": {
            "context_processors": [
                "django.template.context_processors.debug",
                "django.template.context_processors.request",
                "django.contrib.auth.context_processors.auth",
                "django.contrib.messages.context_processors.messages",
            ]
        },
    }
]

ROOT_URLCONF = "server.urls"
WSGI_APPLICATION = "server.wsgi.application"
ASGI_APPLICATION = "server.asgi.application"

try:
    DATABASES = {
        "default": database_config(
            os.environ.get("VV_DATABASE_URL", ""),
            os.environ.get("VV_DATABASE_PATH", str(BASE_DIR / "runs" / "vulncult.sqlite3")),
            env_int("VV_DATABASE_CONN_MAX_AGE", 300),
        )
    }
except ValueError as exc:
    raise ImproperlyConfigured(str(exc)) from exc
if DATABASES["default"]["ENGINE"] == "django.db.backends.sqlite3":
    Path(str(DATABASES["default"]["NAME"])).parent.mkdir(parents=True, exist_ok=True)

# Redis Cache Configuration
# Use Redis for both rate limiting and Django cache in production
REDIS_URL = os.environ.get("VV_REDIS_URL", "").strip()
RATE_LIMIT_BACKEND = os.environ.get("VV_RATE_LIMIT_BACKEND", "memory").strip().lower()
if RATE_LIMIT_BACKEND not in {"memory", "cache"}:
    raise ImproperlyConfigured("VV_RATE_LIMIT_BACKEND must be memory or cache")
if RATE_LIMIT_BACKEND == "cache" and not REDIS_URL:
    raise ImproperlyConfigured("VV_RATE_LIMIT_BACKEND=cache requires VV_REDIS_URL")

if REDIS_URL:
    # Parse Redis URL for connection pooling
    # Format: redis://[:password@]host:port[/db]
    CACHES = {
        "default": {
            "BACKEND": "django.core.cache.backends.redis.RedisCache",
            "LOCATION": REDIS_URL,
            "OPTIONS": {
                "socket_timeout": 5,
                "socket_connect_timeout": 5,
                "retry_on_timeout": True,
                "health_check_interval": 30,
                "max_connections": 50,
            },
            "KEY_PREFIX": "vulncult",
        }
    }
    # Session cache (separate from default for TTL control)
    CACHES["sessions"] = {
        "BACKEND": "django.core.cache.backends.redis.RedisCache",
        "LOCATION": REDIS_URL,
        "OPTIONS": {
            "socket_timeout": 5,
            "socket_connect_timeout": 5,
        },
        "KEY_PREFIX": "vulncult:sessions",
    }
    SESSION_ENGINE = "django.contrib.sessions.backends.cache"
    SESSION_CACHE_ALIAS = "sessions"
else:
    CACHES = {
        "default": {
            "BACKEND": "django.core.cache.backends.locmem.LocMemCache",
            "LOCATION": "vulncult",
        }
    }

DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"
DATA_UPLOAD_MAX_MEMORY_SIZE = env_int("VV_MAX_REQUEST_BYTES", 65536)
FILE_UPLOAD_MAX_MEMORY_SIZE = env_int("VV_MAX_REQUEST_BYTES", 65536)
DATA_UPLOAD_MAX_NUMBER_FIELDS = 1000
USE_TZ = True
TIME_ZONE = "UTC"
LANGUAGE_CODE = "en-us"
APPEND_SLASH = False

STATIC_URL = "/static/"
STATICFILES_DIRS = [BASE_DIR / "static"]

SECURE_CONTENT_TYPE_NOSNIFF = True
X_FRAME_OPTIONS = "DENY"
CSRF_TRUSTED_ORIGINS = env_list("VV_CSRF_TRUSTED_ORIGINS", ())
MAX_REQUEST_BYTES = env_int("VV_MAX_REQUEST_BYTES", 65536)

# Session Configuration
# Admin gets shorter session (15 min), Site gets longer (8 hrs)
# Both configurable via env
SESSION_COOKIE_AGE = env_int("VV_SESSION_AGE", 60 * 60 * 8)  # 8 hours default (site)
SESSION_COOKIE_HTTPONLY = True
SESSION_COOKIE_SAMESITE = "Lax"
CSRF_COOKIE_SAMESITE = "Lax"
SESSION_COOKIE_SECURE = env_bool("VV_SECURE_COOKIES", ENVIRONMENT == "production")
CSRF_COOKIE_SECURE = SESSION_COOKIE_SECURE
# Admin-specific session settings (used in admin middleware)
ADMIN_SESSION_COOKIE_AGE = env_int("VV_ADMIN_SESSION_AGE", 15 * 60)  # 15 minutes
ADMIN_SESSION_COOKIE_NAME = env_str("VV_ADMIN_SESSION_COOKIE_NAME", "vv_admin_session")

SECURE_SSL_REDIRECT = env_bool("VV_SSL_REDIRECT", ENVIRONMENT == "production")
SECURE_HSTS_SECONDS = env_int("VV_HSTS_SECONDS", 31536000 if ENVIRONMENT == "production" else 0)
SECURE_HSTS_INCLUDE_SUBDOMAINS = env_bool("VV_HSTS_INCLUDE_SUBDOMAINS", ENVIRONMENT == "production")
SECURE_HSTS_PRELOAD = env_bool("VV_HSTS_PRELOAD", ENVIRONMENT == "production")
SECURE_REFERRER_POLICY = "same-origin"
if TRUST_PROXY := env_bool("VV_TRUST_PROXY", False):
    SECURE_PROXY_SSL_HEADER = ("HTTP_X_FORWARDED_PROTO", "https")

# Security.txt and well-known endpoints
SECURITY_TXT_ENABLED = env_bool("VV_SECURITY_TXT_ENABLED", True)

SPA_DIR = BASE_DIR / "static" / "spa"
DOCS_DIR = BASE_DIR / "docs"
LEGAL_DIR = BASE_DIR / "legal"
LEGAL_VERSION = os.environ.get("VV_LEGAL_VERSION", "2026-10-23")
REPORT_SCHEMA_VERSION = os.environ.get("VV_REPORT_SCHEMA_VERSION", "2026.10")
LEGAL_ENTITY = os.environ.get("VV_LEGAL_ENTITY", "VulnCult")
LEGAL_EMAIL = os.environ.get("VV_LEGAL_EMAIL", "legal@vulncult.com")
PRIVACY_EMAIL = os.environ.get("VV_PRIVACY_EMAIL", "privacy@vulncult.com")
SECURITY_EMAIL = os.environ.get("VV_SECURITY_EMAIL", "security@vulncult.com")
RUNS_DIR = BASE_DIR / "runs"
MAX_RUNS = env_int("VV_MAX_RUNS", 100)
VERIFIER_SCOPE = os.environ.get("VV_VERIFY_SCOPE", "configured").strip().lower() or "configured"
if VERIFIER_SCOPE not in {"configured", "public", "loopback"}:
    raise ImproperlyConfigured("VV_VERIFY_SCOPE must be configured, public, or loopback")
RATE_LIMIT = env_int("VV_RATE_LIMIT", 12)
RATE_WINDOW = env_int("VV_RATE_WINDOW", 60)
MAX_CONCURRENT_RUNS = env_int("VV_MAX_CONCURRENT", 2)
SCAN_SEMAPHORE_TIMEOUT = env_int("VV_SCAN_SEMAPHORE_TIMEOUT", 30)
SCAN_TIMEOUT = env_int("VV_SCAN_TIMEOUT", 120)
FREE_SCAN_GUARD_SECONDS = max(300, SCAN_TIMEOUT + 120)
FREE_SCAN_LIMIT = env_int("VV_FREE_SCAN_LIMIT", 1)
FREE_SCAN_WINDOW = env_int("VV_FREE_SCAN_WINDOW", 24 * 60 * 60)
FREE_SCAN_MODULES = ("headers", "cookies")
FREE_PREVIEW_FINDINGS = env_int("VV_FREE_PREVIEW_FINDINGS", 1)
FREE_PREVIEW_CHECKS = env_int("VV_FREE_PREVIEW_CHECKS", 3)
ASSESSMENT_AUTOSTART = env_bool("VV_ASSESSMENT_AUTOSTART", True)
ASSESSMENT_MAX_ACTIVE = env_int("VV_ASSESSMENT_MAX_ACTIVE", 3)
ASSESSMENT_JOB_TIMEOUT = env_int("VV_ASSESSMENT_JOB_TIMEOUT", 15 * 60)
ASSESSMENT_POLL_INTERVAL = env_int("VV_ASSESSMENT_POLL_INTERVAL", 2)
LAB_AUTOSTART = env_bool("VV_AUTOSTART_LAB", False)
LAB_SESSION_DIR = os.environ.get("VV_LAB_SESSION_DIR", "/tmp/vv-sessions")

# Site URL (needed early for PAYSTACK_CALLBACK_URL)
SITE_URL = os.environ.get("VV_SITE_URL", "http://127.0.0.1:8099").rstrip("/")

# Email Configuration
# Production: Use SMTP (SendGrid, Resend, Postmark, etc.)
# Development: Console backend
EMAIL_BACKEND = os.environ.get(
    "VV_EMAIL_BACKEND",
    "django.core.mail.backends.smtp.EmailBackend"
    if ENVIRONMENT == "production"
    else "django.core.mail.backends.console.EmailBackend",
)
EMAIL_HOST = os.environ.get("VV_EMAIL_HOST", "localhost")
EMAIL_PORT = env_int("VV_EMAIL_PORT", 587)  # Default to 587 (TLS)
EMAIL_HOST_USER = os.environ.get("VV_EMAIL_HOST_USER", "")
EMAIL_HOST_PASSWORD = os.environ.get("VV_EMAIL_HOST_PASSWORD", "")
EMAIL_USE_TLS = env_bool("VV_EMAIL_USE_TLS", True)  # Default to True for security
EMAIL_USE_SSL = env_bool("VV_EMAIL_USE_SSL", False)
EMAIL_TIMEOUT = env_int("VV_EMAIL_TIMEOUT", 30)
DEFAULT_FROM_EMAIL = os.environ.get("VV_DEFAULT_FROM_EMAIL", "VulnCult <security@vulncult.com>")
SERVER_EMAIL = os.environ.get("VV_SERVER_EMAIL", DEFAULT_FROM_EMAIL)
EMAIL_VERIFICATION_TIMEOUT = env_int("VV_EMAIL_VERIFICATION_TIMEOUT", 24 * 60 * 60)
REQUIRE_VERIFIED_EMAIL = env_bool("VV_REQUIRE_VERIFIED_EMAIL", ENVIRONMENT == "production")

SERVICE_NAME = os.environ.get("VV_SERVICE_NAME", "vulncult.com")
SERVICE_VERSION = os.environ.get("VV_SERVICE_VERSION", "2.0.0")
# Security ledger signing key: base64url of a 32-byte Ed25519 seed. When empty,
# a key is derived from SECRET_KEY (see scanner/ledger.py).
LEDGER_SIGNING_KEY = os.environ.get("VV_LEDGER_SIGNING_KEY", "")
TRUST_PROXY = env_bool("VV_TRUST_PROXY", False)
ANALYTICS_ENABLED = env_bool("VV_ANALYTICS_ENABLED", True)
ANALYTICS_REQUIRE_CONSENT = env_bool("VV_ANALYTICS_REQUIRE_CONSENT", True)
ANALYTICS_CONSENT_DAYS = env_int("VV_ANALYTICS_CONSENT_DAYS", 180)
ANALYTICS_RETENTION_DAYS = env_int("VV_ANALYTICS_RETENTION_DAYS", 90)
PAYMENT_EVENT_RETENTION_DAYS = env_int("VV_PAYMENT_EVENT_RETENTION_DAYS", 365)

# Data retention windows (scanner/retention.py). Unset uses the policy default;
# 0 turns a rule off. Example: VV_RETENTION_API_REQUESTS_DAYS=60
for _name in ("traffic", "api_requests", "webhook_deliveries", "jobs", "anonymous_runs",
              "catalogue_syncs", "daily_tasks", "exposure_alerts", "invitations", "checkouts",
              "leads", "ops_chat", "audit_log", "payment_payloads"):
    _raw = os.environ.get(f"VV_RETENTION_{_name.upper()}_DAYS")
    if _raw is not None and _raw.strip().isdigit():
        globals()[f"RETENTION_{_name.upper()}_DAYS"] = int(_raw)
BILLING_GRACE_DAYS = env_int("VV_BILLING_GRACE_DAYS", 3)
LEAD_RATE_LIMIT = env_int("VV_LEAD_RATE_LIMIT", 8)
LEAD_RATE_WINDOW = env_int("VV_LEAD_RATE_WINDOW", 600)
EVENT_RATE_LIMIT = env_int("VV_EVENT_RATE_LIMIT", 120)
EVENT_RATE_WINDOW = env_int("VV_EVENT_RATE_WINDOW", 60)
AUTH_RATE_LIMIT = env_int("VV_AUTH_RATE_LIMIT", 10)
AUTH_RATE_WINDOW = env_int("VV_AUTH_RATE_WINDOW", 600)
API_RATE_LIMIT = env_int("VV_API_RATE_LIMIT", 30)
API_RATE_WINDOW = env_int("VV_API_RATE_WINDOW", 60)
API_DEFAULT_MONTHLY_LIMIT = env_int("VV_API_MONTHLY_LIMIT", 1000)
API_MAX_KEYS = env_int("VV_API_MAX_KEYS", 5)
API_KEY_PREFIX = os.environ.get("VV_API_KEY_PREFIX", "vc_live")
ORCHESTRATOR_VERSION = os.environ.get("VV_ORCHESTRATOR_VERSION", "2026.10")

# OpenSearch (optional). When configured, runs and findings are indexed for fast
# search and analytics. Leave empty to use the database fallback.
OPENSEARCH_ENABLED = env_bool("VV_OPENSEARCH_ENABLED", False)
OPENSEARCH_URL = os.environ.get("VV_OPENSEARCH_URL", "").strip()
OPENSEARCH_INDEX = os.environ.get("VV_OPENSEARCH_INDEX", "vulncult-runs").strip()
OPENSEARCH_USERNAME = os.environ.get("VV_OPENSEARCH_USERNAME", "").strip()
OPENSEARCH_PASSWORD = os.environ.get("VV_OPENSEARCH_PASSWORD", "").strip()
OPENSEARCH_VERIFY_CERTS = env_bool("VV_OPENSEARCH_VERIFY_CERTS", True)

PAYSTACK_SECRET_KEY = os.environ.get("VV_PAYSTACK_SECRET_KEY", "")
PAYSTACK_PUBLIC_KEY = os.environ.get("VV_PAYSTACK_PUBLIC_KEY", "")
PAYSTACK_API_BASE = os.environ.get("VV_PAYSTACK_API_BASE", "https://api.paystack.co").rstrip("/")
PAYSTACK_CALLBACK_URL = os.environ.get(
    "VV_PAYSTACK_CALLBACK_URL", f"{SITE_URL}/api/payments/paystack/callback"
)
PAYSTACK_ENABLED = env_bool("VV_PAYMENTS_ENABLED", False) and bool(PAYSTACK_SECRET_KEY)

# NVIDIA API Key for agent
NVIDIA_API_KEY = os.environ.get("VV_NVIDIA_API_KEY", "").strip()

# Health check endpoint
HEALTH_CHECK_ENABLED = env_bool("VV_HEALTH_CHECK_ENABLED", True)

# Security.txt
SECURITY_TXT_ENABLED = env_bool("VV_SECURITY_TXT_ENABLED", True)

# CSP Report URI (optional - set to your report-uri.io or similar endpoint)
CSP_REPORT_URI = env_str("VV_CSP_REPORT_URI", "")

# Expect-CT header for Certificate Transparency
SECURE_EXPECT_CT = env_bool("VV_EXPECT_CT", False)

# Admin IP Allowlist (comma-separated IPs or CIDRs)
# Example: "1.2.3.4, 192.168.1.0/24"
ALLOWED_ADMIN_IPS = env_str("VV_ALLOWED_ADMIN_IPS", "")

# Logging Configuration
LOGGING_CONFIG = None  # Disable default logging config
LOG_LEVEL = env_str("VV_LOG_LEVEL", "INFO" if ENVIRONMENT == "production" else "DEBUG")
LOG_FORMAT = env_str("VV_LOG_FORMAT", "json" if ENVIRONMENT == "production" else "console")

# Try to use JSON formatter if python-json-logger is available
try:
    import pythonjsonlogger.jsonlogger  # noqa: F401
    JSON_FORMATTER_AVAILABLE = True
except ImportError:
    JSON_FORMATTER_AVAILABLE = False
    if LOG_FORMAT == "json":
        LOG_FORMAT = "console"

USE_JSON_FORMATTER = JSON_FORMATTER_AVAILABLE and LOG_FORMAT == "json"

formatters = {
    "console": {
        "format": "%(asctime)s %(levelname)s %(name)s %(message)s",
    },
}
if USE_JSON_FORMATTER:
    formatters["json"] = {
        "()": "pythonjsonlogger.jsonlogger.JsonFormatter",
        "format": "%(asctime)s %(levelname)s %(name)s %(message)s %(request_id)s",
    }

logging.config.dictConfig({
    "version": 1,
    "disable_existing_loggers": False,
    "formatters": formatters,
    "filters": {
        "request_id": {
            "()": "scanner.middleware.RequestIDFilter",
        },
    },
    "handlers": {
        "console": {
            "class": "logging.StreamHandler",
            "formatter": "json" if USE_JSON_FORMATTER else "console",
            "filters": ["request_id"],
        },
    },
    "root": {
        "handlers": ["console"],
        "level": LOG_LEVEL,
    },
    "loggers": {
        "django": {"level": "WARNING"},
        "django.request": {"level": "ERROR"},
        "scanner": {"level": LOG_LEVEL},
        "server": {"level": LOG_LEVEL},
    },
})
