from __future__ import annotations

import hashlib
import json
import logging
import time
from collections import defaultdict
from typing import Any

from django.conf import settings
from django.core.cache import cache

logger = logging.getLogger(__name__)

# Cache TTL constants (in seconds)
CACHE_TTL_DNS = 300  # 5 minutes for DNS
CACHE_TTL_TLS = 3600  # 1 hour for TLS cert info
CACHE_TTL_TECH = 86400  # 24 hours for tech fingerprint
CACHE_TTL_ROBOTS = 3600  # 1 hour for robots.txt
CACHE_TTL_SECURITY_TXT = 3600  # 1 hour for security.txt
CACHE_TTL_CDN_WAF = 86400  # 24 hours for CDN/WAF detection
CACHE_TTL_API_DISCOVERY = 3600  # 1 hour for API discovery
CACHE_TTL_EXPOSURE = 1800  # 30 minutes for exposed files check
CACHE_TTL_DIRECTORY_LISTING = 3600  # 1 hour for directory listing

# Local memory cache fallback
_memory_cache: dict[str, tuple[Any, float]] = {}
_memory_cache_lock = defaultdict(dict)


def _cache_key(prefix: str, target: str, *parts: str) -> str:
    """Generate a stable cache key."""
    digest = hashlib.sha256(target.encode("utf-8", "replace")).hexdigest()[:32]
    suffix = "_".join(parts) if parts else ""
    return f"vv:{prefix}:{digest}:{suffix}"


def _get_cached(key: str) -> Any | None:
    """Get from Django cache with memory fallback."""
    try:
        return cache.get(key)
    except Exception:
        logger.exception("cache get failed; using memory fallback")
        entry = _memory_cache.get(key)
        if entry:
            value, expires = entry
            if time.time() < expires:
                return value
            else:
                _memory_cache.pop(key, None)
        return None


def _set_cached(key: str, value: Any, ttl: int) -> None:
    """Set in Django cache with memory fallback."""
    try:
        cache.set(key, value, ttl)
    except Exception:
        logger.exception("cache set failed; using memory fallback")
        _memory_cache[key] = (value, time.time() + ttl)


def cache_dns_lookup(hostname: str) -> list[str] | None:
    """Cache DNS resolution results."""
    key = _cache_key("dns", hostname)
    return _get_cached(key)


def cache_dns_result(hostname: str, ips: list[str]) -> None:
    """Store DNS resolution results."""
    key = _cache_key("dns", hostname)
    _set_cached(key, ips, CACHE_TTL_DNS)


def cache_tls_cert(target_url: str) -> dict[str, Any] | None:
    """Cache TLS certificate info."""
    key = _cache_key("tls_cert", target_url)
    return _get_cached(key)


def cache_tls_result(target_url: str, cert_info: dict[str, Any]) -> None:
    """Store TLS certificate info."""
    key = _cache_key("tls_cert", target_url)
    _set_cached(key, cert_info, CACHE_TTL_TLS)


def cache_tech_fingerprint(target_url: str) -> dict[str, Any] | None:
    """Cache technology fingerprint results."""
    key = _cache_key("tech", target_url)
    return _get_cached(key)


def cache_tech_result(target_url: str, tech_info: dict[str, Any]) -> None:
    """Store technology fingerprint results."""
    key = _cache_key("tech", target_url)
    _set_cached(key, tech_info, CACHE_TTL_TECH)


def cache_robots_txt(target_url: str) -> dict[str, Any] | None:
    """Cache robots.txt content."""
    key = _cache_key("robots", target_url)
    return _get_cached(key)


def cache_robots_result(target_url: str, robots_data: dict[str, Any]) -> None:
    """Store robots.txt content."""
    key = _cache_key("robots", target_url)
    _set_cached(key, robots_data, CACHE_TTL_ROBOTS)


def cache_security_txt(target_url: str) -> dict[str, Any] | None:
    """Cache security.txt content."""
    key = _cache_key("security_txt", target_url)
    return _get_cached(key)


def cache_security_txt_result(target_url: str, security_data: dict[str, Any]) -> None:
    """Store security.txt content."""
    key = _cache_key("security_txt", target_url)
    _set_cached(key, security_data, CACHE_TTL_SECURITY_TXT)


def cache_cdn_waf(target_url: str) -> dict[str, Any] | None:
    """Cache CDN/WAF detection results."""
    key = _cache_key("cdn_waf", target_url)
    return _get_cached(key)


def cache_cdn_waf_result(target_url: str, cdn_data: dict[str, Any]) -> None:
    """Store CDN/WAF detection results."""
    key = _cache_key("cdn_waf", target_url)
    _set_cached(key, cdn_data, CACHE_TTL_CDN_WAF)


def cache_api_discovery(target_url: str) -> dict[str, Any] | None:
    """Cache API discovery results."""
    key = _cache_key("api_discovery", target_url)
    return _get_cached(key)


def cache_api_discovery_result(target_url: str, api_data: dict[str, Any]) -> None:
    """Store API discovery results."""
    key = _cache_key("api_discovery", target_url)
    _set_cached(key, api_data, CACHE_TTL_API_DISCOVERY)


def cache_exposure_check(target_url: str) -> dict[str, Any] | None:
    """Cache exposed files check results."""
    key = _cache_key("exposure", target_url)
    return _get_cached(key)


def cache_exposure_result(target_url: str, exposure_data: dict[str, Any]) -> None:
    """Store exposed files check results."""
    key = _cache_key("exposure", target_url)
    _set_cached(key, exposure_data, CACHE_TTL_EXPOSURE)


def cache_directory_listing(target_url: str) -> dict[str, Any] | None:
    """Cache directory listing results."""
    key = _cache_key("dir_listing", target_url)
    return _get_cached(key)


def cache_directory_listing_result(target_url: str, listing_data: dict[str, Any]) -> None:
    """Store directory listing results."""
    key = _cache_key("dir_listing", target_url)
    _set_cached(key, listing_data, CACHE_TTL_DIRECTORY_LISTING)


def cache_response(key: str, value: Any, ttl: int = 300) -> None:
    """Generic cache setter."""
    _set_cached(key, value, ttl)


def get_cached_response(key: str) -> Any | None:
    """Generic cache getter."""
    return _get_cached(key)


def invalidate_target_cache(target_url: str) -> None:
    """Invalidate all cached data for a target."""
    prefixes = ["dns", "tls_cert", "tech", "robots", "security_txt", "cdn_waf", "api_discovery", "exposure", "dir_listing"]
    for prefix in prefixes:
        key = _cache_key(prefix, target_url)
        try:
            cache.delete(key)
        except Exception:
            pass
        _memory_cache.pop(key, None)


def get_cache_stats() -> dict[str, Any]:
    """Get cache statistics for monitoring."""
    return {
        "memory_cache_size": len(_memory_cache),
        "django_cache_backend": settings.CACHES.get("default", {}).get("BACKEND", "unknown"),
    }