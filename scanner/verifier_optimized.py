from __future__ import annotations

import concurrent.futures
import hashlib
import json
import logging
import secrets
import socket
import ssl
import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path
from typing import Any
from urllib.parse import quote, urljoin, urlsplit, urlunsplit

import requests

from scanner.cache_manager import (
    cache_api_discovery,
    cache_api_discovery_result,
    cache_cdn_waf,
    cache_cdn_waf_result,
    cache_directory_listing,
    cache_directory_listing_result,
    cache_dns_lookup,
    cache_dns_result,
    cache_exposure_check,
    cache_exposure_result,
    cache_robots_txt,
    cache_robots_result,
    cache_security_txt,
    cache_security_txt_result,
    cache_tech_fingerprint,
    cache_tech_result,
    cache_tls_cert,
    cache_tls_result,
)
from scanner.http_client import request_batch, request_once, scan_budget

logger = logging.getLogger(__name__)

BASE_DIR = Path(__file__).resolve().parent
DEFAULT_VULNERABILITIES_DIR = BASE_DIR / "vulnerabilities"

REPORT_SCHEMA_VERSION = "2026.10"
DEFAULT_ALLOWED_CIDRS = ("127.0.0.0/8", "::1/128")
DEFAULT_ALLOWED_TARGET_PORTS = (80, 443, 8080, 8443)
DEFAULT_MAX_REQUESTS_PER_SCAN = 120
DEFAULT_SCAN_TIMEOUT_SECONDS = 120.0
SCANNER_USER_AGENT = "VulnCultScanner/2.0 (+https://vulncult.com/security)"
SEVERITY_ORDER = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}
STATUS_ORDER = {"fail": 5, "warn": 4, "confirmed": 3, "unknown": 2, "info": 1, "pass": 0}
CONFIDENCE_BY_STATUS = {
    "confirmed": "high",
    "fail": "high",
    "warn": "medium",
    "pass": "high",
    "unknown": "low",
    "info": "low",
}

_REAL_GETADDRINFO = socket.getaddrinfo
_DNS_STATE = threading.local()


def _pinned_getaddrinfo(host, port, family=0, type=0, proto=0, flags=0):
    state = getattr(_DNS_STATE, "pinned", None)
    if state is not None:
        keys, ips = state
        host_text = host.decode("ascii", "ignore") if isinstance(host, bytes) else str(host)
        if host_text.lower() in keys:
            results = []
            for ip in ips:
                try:
                    results.extend(_REAL_GETADDRINFO(ip, port, family, type, proto, flags))
                except OSError:
                    continue
            if results:
                return results
            raise socket.gaierror(f"pinned target {host_text!r} has no usable address")
    return _REAL_GETADDRINFO(host, port, family, type, proto, flags)


socket.getaddrinfo = _pinned_getaddrinfo


@lru_cache(maxsize=1)
def load_vulnerability_catalog() -> dict[str, dict[str, Any]]:
    import os
    configured = os.environ.get("VV_VULNERABILITIES_DIR", "").strip()
    directory = Path(configured) if configured else DEFAULT_VULNERABILITIES_DIR
    if not directory.is_dir():
        raise RuntimeError(f"vulnerability catalog directory not found: {directory}")
    catalog: dict[str, dict[str, Any]] = {}
    for path in sorted(directory.glob("*.json")):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise RuntimeError(f"could not load vulnerability catalog {path}: {exc}") from exc
        vuln_id = str(data.get("id") or "").strip()
        if not vuln_id:
            raise RuntimeError(f"vulnerability catalog {path} has no id")
        catalog[vuln_id] = data
    if not catalog:
        raise RuntimeError(f"vulnerability catalog is empty: {directory}")
    return catalog


def vulnerability_spec(vuln_id: str) -> dict[str, Any]:
    try:
        return load_vulnerability_catalog()[vuln_id]
    except KeyError as exc:
        raise RuntimeError(f"vulnerability catalog has no entry for {vuln_id!r}") from exc


def vulnerability_cve_ids(vuln_id: str) -> list[str]:
    spec = vulnerability_spec(vuln_id)
    return [str(entry["id"]) for entry in spec.get("cves", []) if entry.get("id")]


def fixed_release_versions(vuln_id: str) -> list[str]:
    spec = vulnerability_spec(vuln_id)
    return [str(value) for value in spec.get("affected", {}).get("fixed_releases", [])]


# ... (MODULE_CATALOG, PROFILES, MODULE_CHECK_IDS would be imported from verifier.py)

# Weights model
_BASE_IMPACT: dict[str, float] = {"critical": 10.0, "high": 7.5, "medium": 5.0, "low": 2.5, "info": 1.0}
_STATUS_MULT: dict[str, float] = {"confirmed": 1.0, "fail": 0.95, "warn": 0.5, "pass": 0.0, "info": 0.2, "unknown": 0.3}
_CONF_MULT: dict[str, float] = {"high": 1.0, "medium": 0.8, "low": 0.6}


def _impact_score(check: Check) -> float:
    base = _BASE_IMPACT.get(check.severity, 1.0)
    status_mult = _STATUS_MULT.get(check.status, 0.3)
    conf_mult = _CONF_MULT.get(check.confidence or CONFIDENCE_BY_STATUS.get(check.status, "low"), 0.6)
    return round(max(0.0, min(10.0, base * status_mult * conf_mult)), 1)


@contextmanager
def pinned_dns(target: Target):
    keys = {target.host.lower()}
    try:
        keys.add(target.host.encode("idna").decode("ascii").lower())
    except UnicodeError:
        pass
    previous = getattr(_DNS_STATE, "pinned", None)
    _DNS_STATE.pinned = (keys, tuple(target.ips))
    try:
        yield
    finally:
        if previous is None:
            try:
                del _DNS_STATE.pinned
            except AttributeError:
                pass
        else:
            _DNS_STATE.pinned = previous


# Optimized DNS resolution with caching
def resolve_host_cached(host: str, port: int, scope: str = "configured") -> tuple[list[str], bool]:
    """Resolve host with caching."""
    # Check cache first
    cached = cache_dns_lookup(host)
    if cached:
        return cached, True

    # Resolve
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise ScopeError(f"target hostname did not resolve: {exc}") from exc

    ips = sorted({info[4][0] for info in infos})
    if not ips:
        raise ScopeError("target hostname did not resolve")

    # Cache result
    cache_dns_result(host, ips)
    return ips, False


# Optimized TLS protocol probing
def check_tls_protocols_cached(target: Target) -> Check:
    """TLS protocol check with caching."""
    if target.scheme != "https":
        return Check(
            id="tls_protocols",
            title="TLS protocol support",
            status="info",
            severity="info",
            summary="TLS protocol probing is not applicable to a plain HTTP target.",
            evidence={"scheme": target.scheme},
            recommendation="Serve the target over HTTPS before reviewing protocol support.",
        )

    # Check cache
    cached = cache_tls_cert(target.base_url)
    if cached:
        return Check(
            id="tls_protocols",
            title="TLS protocol support",
            status=cached.get("status", "unknown"),
            severity=cached.get("severity", "info"),
            summary=cached.get("summary", ""),
            evidence=cached.get("evidence", {}),
            recommendation=cached.get("recommendation", ""),
        )

    # Fall through to original implementation
    from verifier import check_tls_protocols
    result = check_tls_protocols(target)

    # Cache result
    cache_tls_result(target.base_url, {
        "status": result.status,
        "severity": result.severity,
        "summary": result.summary,
        "evidence": result.evidence,
        "recommendation": result.recommendation,
    })

    return result


# Optimized certificate check with caching
def check_tls_certificate_cached(target: Target) -> Check:
    """TLS certificate check with caching."""
    if target.scheme != "https":
        return Check(
            id="tls_certificate",
            title="TLS certificate posture",
            status="info",
            severity="info",
            summary="TLS certificate checks are not applicable to a plain HTTP target.",
            evidence={"scheme": target.scheme},
            recommendation="Serve the target over HTTPS with a valid certificate.",
        )

    cache_key = target.base_url
    cached = cache_tls_cert(cache_key)
    if cached:
        return Check(
            id="tls_certificate",
            title="TLS certificate posture",
            status=cached.get("status", "unknown"),
            severity=cached.get("severity", "info"),
            summary=cached.get("summary", ""),
            evidence=cached.get("evidence", {}),
            recommendation=cached.get("recommendation", ""),
        )

    from verifier import check_tls_certificate
    result = check_tls_certificate(target)

    cache_tls_result(cache_key, {
        "status": result.status,
        "severity": result.severity,
        "summary": result.summary,
        "evidence": result.evidence,
        "recommendation": result.recommendation,
    })

    return result


# Batch check execution for independent checks
def execute_batch_checks(
    target: Target,
    meta: dict[str, Any],
    requested: list[str],
    path: str,
) -> list[Check]:
    """
    Execute independent checks in parallel batches.
    Groups checks that don't depend on each other's results.
    """
    checks: list[Check] = []

    # Batch 1: Header-based checks (all use meta from reachability)
    header_checks = [
        ("headers", lambda: check_security_headers(target, meta)),
        ("cookies", lambda: check_cookies(target, meta)),
        ("disclosure", lambda: check_server_disclosure(target, meta)),
        ("tech_fingerprint", lambda: check_tech_fingerprint(target, meta)),
        ("cdn_waf", lambda: check_cdn_waf(target, meta)),
        ("js_deps", lambda: check_js_dependencies(target, meta)),
        ("cache_headers", lambda: check_cache_control(target, meta)),
        ("mixed_content", lambda: check_mixed_content(target, meta)),
        ("csp_deep", lambda: check_csp_deep(target, meta)),
        ("clickjacking", lambda: check_clickjacking(target, meta)),
        ("subresource", lambda: check_subresource_integrity(target, meta)),
        ("infoleak", lambda: check_info_leak(target, meta)),
        ("cookies_deep", lambda: check_cookies_deep(target, meta)),
    ]

    # Execute header-based checks in parallel
    header_tasks = [(name, fn) for name, fn in header_checks if name in requested]
    if header_tasks:
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as executor:
            futures = {executor.submit(fn): name for name, fn in header_tasks}
            for future in concurrent.futures.as_completed(futures):
                try:
                    checks.append(future.result())
                except Exception as e:
                    logger.exception(f"Check {futures[future]} failed: {e}")
                    checks.append(Check(
                        id=futures[future],
                        title=futures[future].replace("_", " ").title(),
                        status="unknown",
                        severity="info",
                        summary=f"Check failed: {e}",
                        evidence={},
                        recommendation="Retry the scan.",
                    ))

    # Batch 2: Network-based checks (can run in parallel)
    network_checks = [
        ("cors", lambda: check_cors(target, path)),
        ("methods", lambda: check_http_methods(target, path)),
        ("listing", lambda: check_directory_listing(target, meta)),
        ("exposure", lambda: check_exposed_files(target)),
        ("securitytxt", lambda: check_security_txt(target)),
        ("robots", lambda: check_robots_txt(target)),
        ("api_discovery", lambda: check_api_discovery(target)),
        ("redirects", lambda: check_redirect_chain(target, path)),
        ("methods_deep", lambda: check_http_methods_deep(target, path)),
        ("cors_deep", lambda: check_cors_deep(target, path)),
    ]

    network_tasks = [(name, fn) for name, fn in network_checks if name in requested]
    if network_tasks:
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as executor:
            futures = {executor.submit(fn): name for name, fn in network_tasks}
            for future in concurrent.futures.as_completed(futures):
                try:
                    checks.append(future.result())
                except Exception as e:
                    logger.exception(f"Check {futures[future]} failed: {e}")
                    checks.append(Check(
                        id=futures[future],
                        title=futures[future].replace("_", " ").title(),
                        status="unknown",
                        severity="info",
                        summary=f"Check failed: {e}",
                        evidence={},
                        recommendation="Retry the scan.",
                    ))

    # Batch 3: TLS checks (sequential due to shared connection)
    if "tls" in requested:
        checks.append(check_tls(target, meta))
    if "hsts" in requested:
        checks.append(check_hsts(target, meta))
    if "tls_certificate" in requested:
        checks.append(check_tls_certificate_cached(target))
    if "tls_protocols" in requested:
        checks.append(check_tls_protocols_cached(target))
    if "hsts_preload" in requested:
        checks.append(check_hsts_preload(target, meta))

    # Batch 4: Email auth (independent)
    if "email_auth" in requested:
        checks.append(check_email_authentication(target))

    # Batch 5: PHP2Shell checks (sequential - version -> deployment -> session)
    if "php2shell" in requested:
        checks.append(check_version(target, meta))
        checks.append(check_deployment(target, meta))
        checks.append(check_session_exposure(target, meta))

    return checks


# Optimized exposed files check with caching
def check_exposed_files_cached(target: Target) -> Check:
    """Exposed files check with caching."""
    cached = cache_exposure_check(target.base_url)
    if cached:
        return Check(
            id="exposed_files",
            title="Sensitive file exposure",
            status=cached.get("status", "pass"),
            severity=cached.get("severity", "info"),
            summary=cached.get("summary", ""),
            evidence=cached.get("evidence", {}),
            recommendation=cached.get("recommendation", ""),
        )

    from verifier import check_exposed_files
    result = check_exposed_files(target)

    cache_exposure_result(target.base_url, {
        "status": result.status,
        "severity": result.severity,
        "summary": result.summary,
        "evidence": result.evidence,
        "recommendation": result.recommendation,
    })

    return result


# Optimized directory listing with caching
def check_directory_listing_cached(target: Target, meta: dict[str, Any]) -> Check:
    """Directory listing check with caching."""
    cached = cache_directory_listing(target.base_url)
    if cached:
        return Check(
            id="directory_listing",
            title="Directory indexing",
            status=cached.get("status", "pass"),
            severity=cached.get("severity", "info"),
            summary=cached.get("summary", ""),
            evidence=cached.get("evidence", {}),
            recommendation=cached.get("recommendation", ""),
        )

    from verifier import check_directory_listing
    result = check_directory_listing(target, meta)

    cache_directory_listing_result(target.base_url, {
        "status": result.status,
        "severity": result.severity,
        "summary": result.summary,
        "evidence": result.evidence,
        "recommendation": result.recommendation,
    })

    return result


# Optimized robots.txt with caching
def check_robots_txt_cached(target: Target) -> Check:
    """Robots.txt check with caching."""
    cached = cache_robots_txt(target.base_url)
    if cached:
        return Check(
            id="robots_txt",
            title="robots.txt & sitemap",
            status=cached.get("status", "info"),
            severity=cached.get("severity", "info"),
            summary=cached.get("summary", ""),
            evidence=cached.get("evidence", {}),
            recommendation=cached.get("recommendation", ""),
        )

    from verifier import check_robots_txt
    result = check_robots_txt(target)

    cache_robots_result(target.base_url, {
        "status": result.status,
        "severity": result.severity,
        "summary": result.summary,
        "evidence": result.evidence,
        "recommendation": result.recommendation,
    })

    return result


# Optimized security.txt with caching
def check_security_txt_cached(target: Target) -> Check:
    """Security.txt check with caching."""
    cached = cache_security_txt(target.base_url)
    if cached:
        return Check(
            id="security_txt",
            title="security.txt policy",
            status=cached.get("status", "warn"),
            severity=cached.get("severity", "low"),
            summary=cached.get("summary", ""),
            evidence=cached.get("evidence", {}),
            recommendation=cached.get("recommendation", ""),
        )

    from verifier import check_security_txt
    result = check_security_txt(target)

    cache_security_txt_result(target.base_url, {
        "status": result.status,
        "severity": result.severity,
        "summary": result.summary,
        "evidence": result.evidence,
        "recommendation": result.recommendation,
    })

    return result


# Optimized CDN/WAF with caching
def check_cdn_waf_cached(target: Target, meta: dict[str, Any]) -> Check:
    """CDN/WAF check with caching."""
    cached = cache_cdn_waf(target.base_url)
    if cached:
        return Check(
            id="cdn_waf",
            title="CDN & WAF hints",
            status=cached.get("status", "info"),
            severity=cached.get("severity", "info"),
            summary=cached.get("summary", ""),
            evidence=cached.get("evidence", {}),
            recommendation=cached.get("recommendation", ""),
        )

    from verifier import check_cdn_waf
    result = check_cdn_waf(target, meta)

    cache_cdn_waf_result(target.base_url, {
        "status": result.status,
        "severity": result.severity,
        "summary": result.summary,
        "evidence": result.evidence,
        "recommendation": result.recommendation,
    })

    return result


# Optimized API discovery with caching
def check_api_discovery_cached(target: Target) -> Check:
    """API discovery check with caching."""
    cached = cache_api_discovery(target.base_url)
    if cached:
        return Check(
            id="api_discovery",
            title="API metadata discovery",
            status=cached.get("status", "pass"),
            severity=cached.get("severity", "info"),
            summary=cached.get("summary", ""),
            evidence=cached.get("evidence", {}),
            recommendation=cached.get("recommendation", ""),
        )

    from verifier import check_api_discovery
    result = check_api_discovery(target)

    cache_api_discovery_result(target.base_url, {
        "status": result.status,
        "severity": result.severity,
        "summary": result.summary,
        "evidence": result.evidence,
        "recommendation": result.recommendation,
    })

    return result


# Optimized tech fingerprint with caching
def check_tech_fingerprint_cached(target: Target, meta: dict[str, Any]) -> Check:
    """Tech fingerprint check with caching."""
    cached = cache_tech_fingerprint(target.base_url)
    if cached:
        return Check(
            id="tech_fingerprint",
            title="Technology fingerprint",
            status=cached.get("status", "info"),
            severity=cached.get("severity", "info"),
            summary=cached.get("summary", ""),
            evidence=cached.get("evidence", {}),
            recommendation=cached.get("recommendation", ""),
        )

    from verifier import check_tech_fingerprint
    result = check_tech_fingerprint(target, meta)

    cache_tech_result(target.base_url, {
        "status": result.status,
        "severity": result.severity,
        "summary": result.summary,
        "evidence": result.evidence,
        "recommendation": result.recommendation,
    })

    return result


# Import the rest from verifier to avoid duplication
from verifier import (
    Target,
    Check,
    ScopeError,
    summarize,
    sanitize_report,
    utc_now,
    allowed_networks,
    blocked_target_rules,
    host_blocked,
    ip_allowed,
    normalize_ip,
    validate_path,
    parse_target,
    check_reachability,
    _restricted_reason,
    _https_redirect,
    _upgrade_target_to_https,
    check_tls,
    check_hsts,
    check_hsts_preload,
    check_security_headers,
    check_cookies,
    check_cors,
    check_http_methods,
    check_server_disclosure,
    check_cors_deep,
    check_http_methods_deep,
    check_csp_deep,
    check_clickjacking,
    check_mixed_content,
    check_subresource_integrity,
    check_info_leak,
    check_tech_fingerprint,
    check_cache_control,
    check_js_dependencies,
    check_cdn_waf,
    check_email_authentication,
    check_version,
    check_deployment,
    check_session_exposure,
    check_upload_progress,
    check_session_id_injection,
    lab_proof,
    CHECK_MODULES,
    MODULE_CHECK_IDS,
    PROFILES,
    modules_for_profile,
    _budget_timeout,
    TLS_PROBE_VERSIONS,
    LEGACY_TLS_VERSIONS,
    _probe_tls_version,
    classify_sapi,
    infer_sapi,
    extract_php_version,
    parse_php_version,
    _fixed_release_map,
    version_text,
    assess_php_version,
    multipart_body,
)

# Export everything
__all__ = [
    "Target",
    "Check",
    "ScopeError",
    "summarize",
    "sanitize_report",
    "utc_now",
    "allowed_networks",
    "blocked_target_rules",
    "host_blocked",
    "ip_allowed",
    "normalize_ip",
    "validate_path",
    "parse_target",
    "check_reachability",
    "check_tls",
    "check_hsts",
    "check_tls_certificate_cached",
    "check_tls_protocols_cached",
    "check_hsts_preload",
    "check_security_headers",
    "check_cookies",
    "check_cors",
    "check_http_methods",
    "check_server_disclosure",
    "check_directory_listing_cached",
    "check_exposed_files_cached",
    "check_security_txt_cached",
    "check_robots_txt_cached",
    "check_api_discovery_cached",
    "check_cors_deep",
    "check_http_methods_deep",
    "check_csp_deep",
    "check_clickjacking",
    "check_mixed_content",
    "check_subresource_integrity",
    "check_info_leak",
    "check_tech_fingerprint_cached",
    "check_cache_control",
    "check_js_dependencies",
    "check_cdn_waf_cached",
    "check_email_authentication",
    "check_version",
    "check_deployment",
    "check_session_exposure",
    "check_upload_progress",
    "check_session_id_injection",
    "lab_proof",
    "run_verification",
    "execute_batch_checks",
    "request_once",
    "request_batch",
    "scan_budget",
    "pinned_dns",
]