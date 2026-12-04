from __future__ import annotations

import copy
import ipaddress
import json
import logging
import os
import re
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
from typing import Any, Callable
from urllib.parse import quote, urljoin, urlsplit, urlunsplit

import requests


BASE_DIR = Path(__file__).resolve().parent
DEFAULT_VULNERABILITIES_DIR = BASE_DIR / "vulnerabilities"

REPORT_SCHEMA_VERSION = "2026.10"
DEFAULT_ALLOWED_CIDRS = ("127.0.0.0/8", "::1/128")
DEFAULT_ALLOWED_TARGET_PORTS = (80, 443, 8080, 8443)
DEFAULT_MAX_REQUESTS_PER_SCAN = 120
DEFAULT_SCAN_TIMEOUT_SECONDS = 120.0
SCANNER_USER_AGENT = (
    os.environ.get("VV_SCANNER_USER_AGENT", "").strip()
    or "VulnCultScanner/2.0 (+https://vulncult.com/security)"
)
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


MODULE_CATALOG: list[dict[str, Any]] = [
    {
        "id": "headers",
        "name": "Security headers",
        "category": "Web",
        "severity": "medium",
        "description": "Audits CSP, HSTS, frame protection, MIME sniffing, referrer and permissions policies.",
    },
    {
        "id": "cookies",
        "name": "Cookie security",
        "category": "Web",
        "severity": "medium",
        "description": "Flags session cookies missing Secure, HttpOnly or SameSite protections.",
    },
    {
        "id": "cookies_deep",
        "name": "Cookie deep analysis",
        "category": "Web",
        "severity": "medium",
        "description": "Inspects cookie prefixes, domain/path scope, expiration and cross-site leakage.",
    },
    {
        "id": "cors",
        "name": "CORS policy",
        "category": "Web",
        "severity": "high",
        "description": "Detects reflected origins and wildcard policies that expose authenticated data.",
    },
    {
        "id": "cors_deep",
        "name": "CORS deep analysis",
        "category": "Web",
        "severity": "high",
        "description": "Tests null-origin, preflight, and credential-bearing origin reflection behavior.",
    },
    {
        "id": "methods",
        "name": "HTTP methods",
        "category": "Web",
        "severity": "low",
        "description": "Reviews advertised methods and highlights risky options such as TRACE.",
    },
    {
        "id": "methods_deep",
        "name": "HTTP methods (deep)",
        "category": "Web",
        "severity": "medium",
        "description": "Probes a wider method set and checks Allow/Access-Control headers for consistency.",
    },
    {
        "id": "disclosure",
        "name": "Server disclosure",
        "category": "Web",
        "severity": "low",
        "description": "Identifies banners and version headers that help attackers fingerprint the stack.",
    },
    {
        "id": "tech_fingerprint",
        "name": "Technology fingerprint",
        "category": "Web",
        "severity": "low",
        "description": "Fingerprints frameworks, CMS, and libraries from headers, cookies, and body markers.",
    },
    {
        "id": "listing",
        "name": "Directory listing",
        "category": "Web",
        "severity": "medium",
        "description": "Looks for exposed directory indexes that reveal files and application structure.",
    },
    {
        "id": "tls",
        "name": "TLS & transport",
        "category": "Transport",
        "severity": "high",
        "description": "Confirms encrypted transport and evaluates HTTP Strict Transport Security.",
    },
    {
        "id": "hsts_preload",
        "name": "HSTS preload eligibility",
        "category": "Transport",
        "severity": "low",
        "description": "Checks whether the HSTS policy meets browser preload-list requirements.",
    },
    {
        "id": "redirects",
        "name": "Redirect chain",
        "category": "Transport",
        "severity": "medium",
        "description": "Reviews redirect chains for open redirects, protocol downgrades, and loops.",
    },
    {
        "id": "exposure",
        "name": "Sensitive files",
        "category": "Exposure",
        "severity": "high",
        "description": "Checks a short list of high-signal paths such as .git, .env and server status pages.",
    },
    {
        "id": "securitytxt",
        "name": "security.txt",
        "category": "Exposure",
        "severity": "low",
        "description": "Validates RFC 9116 security.txt presence, fields, and expiry.",
    },
    {
        "id": "robots",
        "name": "robots.txt & sitemap",
        "category": "Exposure",
        "severity": "low",
        "description": "Parses robots.txt for disallowed paths and referenced sitemaps.",
    },
    {
        "id": "api_discovery",
        "name": "API discovery",
        "category": "Exposure",
        "severity": "medium",
        "description": "Looks for OpenAPI/Swagger, GraphQL, and well-known API metadata endpoints.",
    },
    {
        "id": "infoleak",
        "name": "Information leakage",
        "category": "Web",
        "severity": "medium",
        "description": "Detects source maps, comments, debug output, and verbose error messages.",
    },
    {
        "id": "mixed_content",
        "name": "Mixed content",
        "category": "Web",
        "severity": "medium",
        "description": "Detects HTTP subresources referenced from an HTTPS page.",
    },
    {
        "id": "csp_deep",
        "name": "CSP deep analysis",
        "category": "Web",
        "severity": "medium",
        "description": "Analyzes CSP directives for bypasses, missing defaults, and unsafe sources.",
    },
    {
        "id": "clickjacking",
        "name": "Clickjacking",
        "category": "Web",
        "severity": "medium",
        "description": "Checks frame-ancestors and X-Frame-Options for framing protection.",
    },
    {
        "id": "subresource",
        "name": "Subresource integrity",
        "category": "Web",
        "severity": "medium",
        "description": "Verifies integrity attributes on externally loaded scripts and stylesheets.",
    },
    {
        "id": "js_deps",
        "name": "JavaScript dependencies",
        "category": "Web",
        "severity": "info",
        "description": "Inventories client-side scripts and known library versions (passive).",
    },
    {
        "id": "cache_headers",
        "name": "Cache control",
        "category": "Web",
        "severity": "low",
        "description": "Detects sensitive responses cached by shared or browser caches.",
    },
    {
        "id": "cdn_waf",
        "name": "CDN & WAF hints",
        "category": "Edge",
        "severity": "info",
        "description": "Identifies CDN, reverse proxy, and WAF providers from response headers.",
    },
    {
        "id": "email_auth",
        "name": "Email authentication",
        "category": "Email",
        "severity": "medium",
        "description": "Checks SPF, DKIM, and DMARC DNS records for the target domain.",
    },
    {
        "id": "php2shell",
        "name": "PHP2Shell CVEs",
        "category": "Runtime",
        "severity": "critical",
        "cves": vulnerability_cve_ids("php2shell"),
        "fixed_versions": fixed_release_versions("php2shell"),
        "description": "Assesses the published PHP2Shell CVE set across vulnerable PHP branches and deployment SAPIs.",
    },
    {
        "id": "port_scan",
        "name": "Port scanning",
        "category": "Network",
        "severity": "high",
        "description": "Connect-scans 38 common service ports and flags risky exposed services such as databases, remote desktop and the Docker API.",
    },
    {
        "id": "service_detection",
        "name": "Service detection",
        "category": "Network",
        "severity": "high",
        "description": "Identifies service versions, TLS certificates, and HTTP titles on open ports.",
    },
    {
        "id": "os_fingerprint",
        "name": "OS fingerprinting",
        "category": "Network",
        "severity": "medium",
        "description": "TCP/IP stack fingerprinting to identify operating system family and version.",
    },
    {
        "id": "dns_enumeration",
        "name": "DNS enumeration",
        "category": "Network",
        "severity": "medium",
        "description": "Enumerates DNS records (A, AAAA, MX, NS, TXT, CNAME), checks zone transfer, and finds subdomains.",
    },
    {
        "id": "active_exploits",
        "name": "Active exploit verification",
        "category": "Active",
        "severity": "critical",
        "description": "Executes safe proof-of-concept templates against authorized targets to confirm exploitability.",
    },
    {
        "id": "web_vulns",
        "name": "Web vulnerability scanning",
        "category": "Active",
        "severity": "critical",
        "description": "Active checks for SQL injection, XSS, path traversal, SSRF, and RCE against authorized targets.",
    },
    {
        "id": "secrets_exposure",
        "name": "Exposed credentials",
        "category": "AI code",
        "severity": "critical",
        "description": "Finds API keys, tokens, and private keys committed into files the browser can fetch.",
    },
    {
        "id": "insecure_auth_patterns",
        "name": "Weak authentication patterns",
        "category": "AI code",
        "severity": "high",
        "description": "Flags tokens kept in browser storage, unprotected auth cookies, and missing rate limiting.",
    },
    {
        "id": "prototype_pollution",
        "name": "Prototype pollution",
        "category": "AI code",
        "severity": "high",
        "description": "Finds prototype-pollution sinks in the JavaScript bundles the site ships.",
    },
    {
        "id": "dom_clobbering",
        "name": "DOM clobbering",
        "category": "AI code",
        "severity": "medium",
        "description": "Flags element names that shadow built-in browser globals.",
    },
    {
        "id": "jwt_issues",
        "name": "JWT weaknesses",
        "category": "AI code",
        "severity": "high",
        "description": "Inspects exposed JSON Web Tokens for the 'none' algorithm and missing expiration.",
    },
    {
        "id": "ai_feature_risks",
        "name": "AI feature surface",
        "category": "AI code",
        "severity": "high",
        "description": "Finds exposed model endpoints and system prompts leaked to the client.",
    },
    {
        "id": "supply_chain_risks",
        "name": "Dependency manifests",
        "category": "AI code",
        "severity": "medium",
        "description": "Detects publicly downloadable dependency manifests and risky patterns in them.",
    },
    {
        "id": "client_side_validation",
        "name": "Browser-only validation",
        "category": "AI code",
        "severity": "medium",
        "description": "Flags forms whose only visible validation runs in the browser.",
    },
    {
        "id": "crypto_weaknesses",
        "name": "Weak cryptography",
        "category": "AI code",
        "severity": "high",
        "description": "Spots broken primitives such as MD5, SHA-1, RC4, and DES in shipped code.",
    },
    {
        "id": "known_vulns",
        "name": "Known vulnerabilities",
        "category": "Vulnerabilities",
        "severity": "high",
        "description": "Matches detected software versions against known CVEs, ranked by active exploitation (offline).",
    },
]

PROFILES: dict[str, list[str]] = {
    "full": [module["id"] for module in MODULE_CATALOG],
    "free": ["headers", "cookies"],
    "web": ["headers", "cookies", "cookies_deep", "cors", "cors_deep", "methods", "methods_deep", "disclosure", "tech_fingerprint", "listing", "securitytxt", "robots", "api_discovery", "infoleak", "mixed_content", "csp_deep", "clickjacking", "subresource", "js_deps", "cache_headers", "known_vulns"],
    "transport": ["tls", "hsts_preload", "redirects"],
    "exposure": ["exposure", "securitytxt", "robots", "api_discovery", "infoleak", "mixed_content"],
    "email": ["email_auth"],
    "edge": ["cdn_waf"],
    "infrastructure": ["tls", "methods", "disclosure", "exposure", "cdn_waf", "known_vulns"],
    "php": ["php2shell"],
    "network": ["port_scan", "service_detection", "os_fingerprint", "dns_enumeration"],
    "ai_code": [
        "secrets_exposure", "insecure_auth_patterns", "prototype_pollution", "dom_clobbering",
        "jwt_issues", "ai_feature_risks", "supply_chain_risks", "client_side_validation",
        "crypto_weaknesses",
    ],
    "active": ["active_exploits", "web_vulns", "port_scan", "service_detection"],
    "comprehensive": [
        "headers", "cookies", "cookies_deep", "cors", "cors_deep", "methods", "methods_deep",
        "disclosure", "tech_fingerprint", "listing", "securitytxt", "robots", "api_discovery",
        "infoleak", "mixed_content", "csp_deep", "clickjacking", "subresource", "js_deps",
        "cache_headers", "tls", "hsts_preload", "redirects", "exposure", "email_auth", "cdn_waf",
        "port_scan", "service_detection", "os_fingerprint", "dns_enumeration",
        "active_exploits", "web_vulns", "php2shell",
        "secrets_exposure", "insecure_auth_patterns", "prototype_pollution", "dom_clobbering",
        "jwt_issues", "ai_feature_risks", "supply_chain_risks", "client_side_validation",
        "crypto_weaknesses", "known_vulns",
    ],
}

MODULE_CHECK_IDS: dict[str, list[str]] = {
    "headers": ["security_headers"],
    "cookies": ["cookies"],
    "cookies_deep": ["cookie_attributes_deep"],
    "cors": ["cors"],
    "cors_deep": ["cors_deep"],
    "methods": ["http_methods"],
    "methods_deep": ["http_methods_deep"],
    "disclosure": ["server_disclosure"],
    "tech_fingerprint": ["tech_fingerprint"],
    "listing": ["directory_listing"],
    "tls": ["tls", "hsts", "tls_certificate", "tls_protocols"],
    "hsts_preload": ["hsts_preload"],
    "redirects": ["redirect_chain"],
    "exposure": ["exposed_files"],
    "securitytxt": ["security_txt"],
    "robots": ["robots_txt"],
    "api_discovery": ["api_discovery"],
    "infoleak": ["info_leak"],
    "mixed_content": ["mixed_content"],
    "csp_deep": ["csp_deep"],
    "clickjacking": ["clickjacking"],
    "subresource": ["subresource_integrity"],
    "js_deps": ["js_dependencies"],
    "cache_headers": ["cache_control"],
    "cdn_waf": ["cdn_waf"],
    "email_auth": ["email_authentication"],
    "php2shell": [
        "version",
        "deployment",
        "upload_progress",
        "session_id_injection",
        "session_exposure",
        "active_probes",
        "lab_chain_a",
    ],
    "port_scan": ["port_scan_tcp"],
    "service_detection": ["service_version", "service_tls", "service_http_title"],
    "os_fingerprint": ["os_fingerprint_tcp"],
    "dns_enumeration": ["dns_records", "dns_zone_transfer", "dns_subdomains"],
    "active_exploits": ["exploit_template_run"],
    "web_vulns": ["sqli_basic", "xss_reflected", "path_traversal", "ssrf_basic", "rce_basic"],
    "secrets_exposure": ["secrets_exposure"],
    "insecure_auth_patterns": ["insecure_auth_patterns"],
    "prototype_pollution": ["prototype_pollution"],
    "dom_clobbering": ["dom_clobbering"],
    "jwt_issues": ["jwt_issues"],
    "ai_feature_risks": ["ai_feature_risks"],
    "supply_chain_risks": ["supply_chain_risks"],
    "client_side_validation": ["client_side_validation"],
    "crypto_weaknesses": ["crypto_weaknesses"],
    # Plus one dynamic "vuln_<product_key>" check per matched product (see check_module).
    "known_vulns": ["software_inventory"],
}

for _module in MODULE_CATALOG:
    _module["checks"] = len(MODULE_CHECK_IDS.get(str(_module["id"]), []))

CHECK_MODULES: dict[str, str] = {"scope": "core", "reachability": "core"}
for _module_id, _check_ids in MODULE_CHECK_IDS.items():
    for _check_id in _check_ids:
        CHECK_MODULES[_check_id] = _module_id

# Check ids generated per finding rather than listed in MODULE_CHECK_IDS.
DYNAMIC_CHECK_PREFIXES: dict[str, str] = {"vuln_": "known_vulns"}


def check_module(check_id: str, default: str = "core") -> str:
    """The module a check id belongs to, including dynamic ids such as vuln_<product>."""
    if check_id in CHECK_MODULES:
        return CHECK_MODULES[check_id]
    for prefix, module_id in DYNAMIC_CHECK_PREFIXES.items():
        if check_id.startswith(prefix):
            return module_id
    return default


def modules_for_profile(profile: str) -> list[str]:
    return list(PROFILES.get((profile or "full").strip().lower(), PROFILES["full"]))


def module_name(module_id: str) -> str:
    for module in MODULE_CATALOG:
        if module["id"] == module_id:
            return str(module["name"])
    return "Core"


class ScopeError(ValueError):
    pass


@dataclass
class Target:
    original: str
    scheme: str
    host: str
    port: int
    base_path: str
    ips: list[str]
    is_loopback: bool
    base_url: str
    verify_tls: bool
    scope: str = "configured"
    tls_verification_error: str = ""
    # Authentication configuration
    auth_cookies: dict[str, str] = field(default_factory=dict)
    auth_headers: dict[str, str] = field(default_factory=dict)
    auth_basic: tuple[str, str] | None = None  # (username, password)
    auth_bearer: str | None = None


@dataclass
class Check:
    id: str
    title: str
    status: str
    severity: str
    summary: str
    evidence: dict[str, Any] = field(default_factory=dict)
    recommendation: str = ""
    duration_ms: int = 0
    module: str = ""
    confidence: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "title": self.title,
            "status": self.status,
            "severity": self.severity,
            "summary": self.summary,
            "evidence": self.evidence,
            "recommendation": self.recommendation,
            "duration_ms": self.duration_ms,
            "module": self.module,
            "module_name": module_name(self.module),
            "confidence": self.confidence or CONFIDENCE_BY_STATUS.get(self.status, "low"),
            "impact_score": _impact_score(self),
        }


# Weights model roughly how much each check's weakness shortens an attacker's
# path. Base score is the severity weight; confidence and status scale it.
_BASE_IMPACT: dict[str, float] = {"critical": 10.0, "high": 7.5, "medium": 5.0, "low": 2.5, "info": 1.0}
_STATUS_MULT: dict[str, float] = {"confirmed": 1.0, "fail": 0.95, "warn": 0.5, "pass": 0.0, "info": 0.2, "unknown": 0.3}
_CONF_MULT: dict[str, float] = {"high": 1.0, "medium": 0.8, "low": 0.6}


def _impact_score(check: Check) -> float:
    """Deterministic 0–10 impact score combining severity, status and confidence."""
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


def _env_number(name: str, default: float, *, minimum: float = 0) -> float:
    try:
        value = float(os.environ.get(name, default))
    except (TypeError, ValueError):
        return default
    return value if value >= minimum else default


@dataclass
class ScanBudget:
    max_requests: int
    timeout: float
    started: float = field(default_factory=time.monotonic)
    used: int = 0

    @property
    def deadline(self) -> float:
        return self.started + self.timeout if self.timeout > 0 else float("inf")


_BUDGET_STATE = threading.local()
_CURRENT_TARGET = threading.local()


def _get_current_target() -> Target | None:
    return getattr(_CURRENT_TARGET, "current", None)


def _set_current_target(target: Target | None):
    _CURRENT_TARGET.current = target


@contextmanager
def current_target(target: Target | None):
    """Context manager to set the current target for authentication."""
    previous = getattr(_CURRENT_TARGET, "current", None)
    _CURRENT_TARGET.current = target
    try:
        yield
    finally:
        _CURRENT_TARGET.current = previous


@contextmanager
def scan_budget(
    max_requests: int | None = None,
    timeout: float | None = None,
):
    previous = getattr(_BUDGET_STATE, "current", None)
    if previous is not None:
        yield previous
        return
    budget = ScanBudget(
        max_requests=(
            max(1, int(_env_number("VV_MAX_REQUESTS_PER_SCAN", DEFAULT_MAX_REQUESTS_PER_SCAN)))
            if max_requests is None
            else max(1, int(max_requests))
        ),
        timeout=(
            _env_number("VV_SCAN_TIMEOUT", DEFAULT_SCAN_TIMEOUT_SECONDS)
            if timeout is None
            else max(0.0, float(timeout))
        ),
    )
    _BUDGET_STATE.current = budget
    try:
        yield budget
    finally:
        try:
            del _BUDGET_STATE.current
        except AttributeError:
            pass


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def allowed_target_ports() -> tuple[int, ...]:
    raw = os.environ.get("VV_ALLOWED_TARGET_PORTS", "")
    ports = []
    for value in raw.split(","):
        value = value.strip()
        if not value:
            continue
        try:
            port = int(value)
        except ValueError:
            continue
        if 1 <= port <= 65535:
            ports.append(port)
    return tuple(ports) or DEFAULT_ALLOWED_TARGET_PORTS


def allowed_networks(scope: str = "configured") -> list[ipaddress._BaseNetwork]:
    if scope == "loopback":
        values = list(DEFAULT_ALLOWED_CIDRS)
    elif scope == "public":
        values = ["0.0.0.0/0", "::/0"]
    elif scope == "configured":
        raw = os.environ.get("VV_ALLOWED_CIDRS", "")
        values = [part.strip() for part in raw.split(",") if part.strip()] or list(DEFAULT_ALLOWED_CIDRS)
    else:
        raise ValueError("invalid target scope")
    networks = []
    for value in values:
        try:
            networks.append(ipaddress.ip_network(value, strict=False))
        except ValueError:
            continue
    return networks


def normalize_ip(value: str) -> ipaddress._BaseAddress:
    address = ipaddress.ip_address(value)
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
        return address.ipv4_mapped
    return address


def blocked_target_rules() -> tuple[list[str], list[ipaddress._BaseNetwork]]:
    raw = os.environ.get("VV_BLOCKED_TARGETS", "")
    hosts: list[str] = []
    networks: list[ipaddress._BaseNetwork] = []
    for value in raw.split(","):
        value = value.strip().lower().rstrip(".")
        if not value:
            continue
        candidate = value[2:] if value.startswith("*.") else value
        try:
            networks.append(ipaddress.ip_network(candidate, strict=False))
            continue
        except ValueError:
            pass
        hosts.append(candidate)
    return hosts, networks


def host_blocked(host: str, patterns: list[str]) -> bool:
    lowered = (host or "").lower().rstrip(".")
    return any(lowered == pattern or lowered.endswith(f".{pattern}") for pattern in patterns)


def ip_allowed(
    value: str,
    networks: list[ipaddress._BaseNetwork],
    *,
    require_global: bool = False,
) -> bool:
    address = normalize_ip(value)
    if require_global and not address.is_global:
        return False
    return any(address in network for network in networks)


def validate_path(value: str, *, default: str = "/") -> str:
    value = (value or default).strip()
    if not value.startswith("/"):
        value = "/" + value
    if len(value) > 512 or "\r" in value or "\n" in value:
        raise ValueError("invalid path")
    return value


def parse_target(raw: str, scope: str = "configured") -> Target:
    raw = (raw or "").strip()
    if not raw:
        raise ScopeError("target URL is required")
    if len(raw) > 2048:
        raise ScopeError("target URL is too long")
    parsed = urlsplit(raw)
    if parsed.scheme.lower() not in ("http", "https"):
        raise ScopeError("target must use http:// or https://")
    if parsed.username or parsed.password:
        raise ScopeError("target URLs with credentials are not allowed")
    if not parsed.hostname:
        raise ScopeError("target hostname is missing")
    if parsed.query or parsed.fragment:
        raise ScopeError("target must not include a query string or fragment")
    scheme = parsed.scheme.lower()
    host = parsed.hostname
    blocked_hosts, blocked_networks = blocked_target_rules()
    if host_blocked(host, blocked_hosts):
        raise ScopeError("target is blocked by operator policy")
    try:
        port = parsed.port or (443 if scheme == "https" else 80)
    except ValueError as exc:
        raise ScopeError("invalid target port") from exc
    if port < 1 or port > 65535:
        raise ScopeError("invalid target port")

    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise ScopeError(f"target hostname did not resolve: {exc}") from exc

    ips = sorted({info[4][0] for info in infos})
    if not ips:
        raise ScopeError("target hostname did not resolve")
    if any(
        normalize_ip(ip) in network
        for ip in ips
        for network in blocked_networks
    ):
        raise ScopeError("target is blocked by operator policy")

    networks = allowed_networks(scope)
    require_global = scope == "public"
    blocked = [ip for ip in ips if not ip_allowed(ip, networks, require_global=require_global)]
    if blocked:
        if require_global:
            detail = "public scans only accept globally routable addresses"
        else:
            allowed = ", ".join(str(network) for network in networks)
            detail = f"allowed: {allowed}"
        raise ScopeError(
            f"target resolves outside the configured scope (blocked: {', '.join(blocked)}; {detail})"
        )

    is_loopback = all(normalize_ip(ip).is_loopback for ip in ips)
    if not is_loopback and port not in allowed_target_ports():
        allowed_ports = ", ".join(str(value) for value in allowed_target_ports())
        raise ScopeError(
            f"target port {port} is not allowed for external targets (allowed: {allowed_ports})"
        )
    host_part = f"[{host}]" if ":" in host else host
    base_path = parsed.path.rstrip("/")
    base_url = urlunsplit((scheme, f"{host_part}:{port}", base_path, "", ""))
    return Target(
        original=raw,
        scheme=scheme,
        host=host,
        port=port,
        base_path=base_path,
        ips=ips,
        is_loopback=is_loopback,
        base_url=base_url,
        verify_tls=not is_loopback,
        scope=scope,
    )


def request_once(
    method: str,
    url: str,
    *,
    headers: dict[str, str] | None = None,
    data: bytes | str | None = None,
    timeout: float = 8.0,
    max_body: int = 262144,
    verify_tls: bool = True,
    target: Target | None = None,
) -> dict[str, Any]:
    started = time.monotonic()
    session = requests.Session()
    session.trust_env = False
    request_headers = dict(headers or {})
    request_headers.setdefault("Connection", "close")
    request_headers.setdefault("User-Agent", SCANNER_USER_AGENT)
    request_headers.setdefault("Accept", "*/*")

    # Apply authentication from target if available
    if target:
        if target.auth_basic:
            import base64
            credentials = base64.b64encode(f"{target.auth_basic[0]}:{target.auth_basic[1]}".encode()).decode()
            request_headers["Authorization"] = f"Basic {credentials}"
        elif target.auth_bearer:
            request_headers["Authorization"] = f"Bearer {target.auth_bearer}"
        if target.auth_cookies:
            cookie_header = "; ".join(f"{k}={v}" for k, v in target.auth_cookies.items())
            request_headers["Cookie"] = cookie_header
        if target.auth_headers:
            request_headers.update(target.auth_headers)

    request_headers.setdefault("Connection", "close")
    request_headers.setdefault("User-Agent", SCANNER_USER_AGENT)
    request_headers.setdefault("Accept", "*/*")
    result: dict[str, Any] = {
        "ok": False,
        "url": url,
        "method": method,
        "status": None,
        "headers": {},
        "body": "",
        "body_truncated": False,
        "set_cookie": [],
        "elapsed_ms": 0,
        "error": None,
    }
    budget = getattr(_BUDGET_STATE, "current", None)
    if budget is not None:
        now = time.monotonic()
        if budget.max_requests > 0 and budget.used >= budget.max_requests:
            result["error"] = "scan request budget exhausted"
            result["elapsed_ms"] = int((now - started) * 1000)
            session.close()
            return result
        remaining = budget.deadline - now
        if remaining <= 0:
            result["error"] = "scan deadline exceeded"
            result["elapsed_ms"] = int((now - started) * 1000)
            session.close()
            return result
        timeout = min(timeout, max(0.1, remaining))
        budget.used += 1
    try:
        response = session.request(
            method,
            url,
            headers=request_headers,
            data=data,
            timeout=timeout,
            allow_redirects=False,
            stream=True,
            verify=verify_tls,
        )
        raw = response.raw.read(max_body + 1, decode_content=True)
        truncated = len(raw) > max_body
        raw = raw[:max_body]
        try:
            set_cookie = response.raw.headers.getlist("Set-Cookie")
        except AttributeError:
            set_cookie = []
        result.update(
            {
                "ok": True,
                "status": response.status_code,
                "headers": {key: value for key, value in response.headers.items()},
                "body": raw.decode("utf-8", "replace"),
                "body_truncated": truncated,
                "set_cookie": set_cookie,
                "elapsed_ms": int((time.monotonic() - started) * 1000),
            }
        )
    except requests.exceptions.SSLError as exc:
        result["error"] = f"TLS error: {exc}"
    except requests.exceptions.Timeout:
        result["error"] = "request timed out"
    except requests.exceptions.ConnectionError as exc:
        result["error"] = f"connection error: {exc}"
    except requests.exceptions.RequestException as exc:
        result["error"] = f"request error: {exc}"
    finally:
        result["elapsed_ms"] = result["elapsed_ms"] or int((time.monotonic() - started) * 1000)
        session.close()
    return result


def multipart_body(
    fields: list[tuple[str, str]],
    files: list[tuple[str, str, bytes, str]],
    boundary: str,
) -> bytes:
    chunks: list[bytes] = []
    for name, value in fields:
        chunks.append(
            f'--{boundary}\r\nContent-Disposition: form-data; name="{name}"\r\n\r\n{value}\r\n'.encode()
        )
    for name, filename, content, content_type in files:
        chunks.append(
            (
                f'--{boundary}\r\nContent-Disposition: form-data; name="{name}"; '
                f'filename="{filename}"\r\nContent-Type: {content_type}\r\n\r\n'
            ).encode()
        )
        chunks.append(content)
        chunks.append(b"\r\n")
    chunks.append(f"--{boundary}--\r\n".encode())
    return b"".join(chunks)


def extract_php_version(text: str) -> str | None:
    patterns = (
        r"PHP[/ ]?v?(\d+\.\d+\.\d+)",
        r"PHP\s+Version\s+(\d+\.\d+\.\d+)",
        r"php[_-]?version[\"']?\s*[:=]\s*[\"']?(\d+\.\d+\.\d+)",
    )
    for pattern in patterns:
        match = re.search(pattern, text or "", re.IGNORECASE)
        if match:
            return match.group(1)
    return None


def parse_php_version(version: str | None) -> tuple[int, int, int] | None:
    match = re.match(r"(\d+)\.(\d+)\.(\d+)", (version or "").strip())
    if not match:
        return None
    return tuple(int(part) for part in match.groups())


def _fixed_release_map(spec: dict[str, Any]) -> dict[tuple[int, int], tuple[int, int, int]]:
    fixed: dict[tuple[int, int], tuple[int, int, int]] = {}
    for release in spec.get("affected", {}).get("fixed_releases", []):
        parsed = parse_php_version(str(release))
        if parsed is not None:
            fixed[(parsed[0], parsed[1])] = parsed
    return fixed


def version_text(value: tuple[int, int, int] | None) -> str | None:
    return ".".join(str(part) for part in value) if value else None


def assess_php_version(
    version: str | None,
    spec: dict[str, Any] | None = None,
) -> dict[str, Any]:
    spec = spec or vulnerability_spec("php2shell")
    affected = spec.get("affected", {})
    minimum = parse_php_version(str(affected.get("min_version", "")))
    maximum = parse_php_version(str(affected.get("max_version", "")))
    fixed_map = _fixed_release_map(spec)
    range_text = f"{version_text(minimum) or 'unknown'} through {version_text(maximum) or 'unknown'}"

    if not version:
        return {
            "status": "unknown",
            "severity": "info",
            "summary": "PHP version was not exposed by the target.",
            "fixed_version": None,
            "affected": None,
            "branch": None,
            "range": range_text,
            "recommendation": "Confirm the runtime version from server inventory before treating the target as unaffected.",
        }

    parsed = parse_php_version(version)
    if parsed is None:
        return {
            "status": "unknown",
            "severity": "info",
            "summary": f"Could not parse PHP version {version!r}.",
            "fixed_version": None,
            "affected": None,
            "branch": None,
            "range": range_text,
            "recommendation": "Confirm the runtime version from server inventory.",
        }

    branch = (parsed[0], parsed[1])
    branch_text = f"{branch[0]}.{branch[1]}"
    fixed = fixed_map.get(branch)
    fixed_text = version_text(fixed)
    in_published_range = (
        (minimum is None or parsed >= minimum) and (maximum is None or parsed <= maximum)
    )

    if fixed is not None and parsed >= fixed:
        return {
            "status": "pass",
            "severity": "info",
            "summary": f"PHP {version} is at or above the fixed {branch_text} release {fixed_text}.",
            "fixed_version": fixed_text,
            "affected": False,
            "branch": branch_text,
            "range": range_text,
            "recommendation": (
                str(
                    spec.get("recommendations", {}).get(
                        "fixed", "Keep PHP updated and restart every worker after upgrading."
                    )
                )
                + " "
                + str(spec.get("recommendations", {}).get("residual", ""))
            ).strip(),
        }
    if fixed is not None:
        return {
            "status": "fail",
            "severity": "critical",
            "summary": f"PHP {version} is below the fixed {branch_text} release {fixed_text}.",
            "fixed_version": fixed_text,
            "affected": True,
            "branch": branch_text,
            "range": range_text,
            "recommendation": (
                f"Upgrade to PHP {fixed_text} or later and restart every worker. "
                + str(spec.get("recommendations", {}).get("interim", ""))
            ).strip(),
        }
    if in_published_range:
        return {
            "status": "fail",
            "severity": "critical",
            "summary": (
                f"PHP {version} is inside the published affected range ({range_text}) "
                f"and the {branch_text} branch has no official upstream fix."
            ),
            "fixed_version": None,
            "affected": True,
            "branch": branch_text,
            "range": range_text,
            "recommendation": (
                "Upgrade to a supported PHP branch with a fixed release and restart every worker. "
                + str(spec.get("recommendations", {}).get("interim", ""))
            ).strip(),
        }
    return {
        "status": "pass",
        "severity": "info",
        "summary": f"PHP {version} is outside the published affected range ({range_text}).",
        "fixed_version": None,
        "affected": False,
        "branch": branch_text,
        "range": range_text,
        "recommendation": "Confirm the vendor advisory for this branch and keep PHP updated.",
    }


def infer_sapi(headers: dict[str, str], body: str, version: str | None) -> str:
    lower_body = (body or "").lower()
    server = (headers.get("Server") or "").lower()
    powered = (headers.get("X-Powered-By") or "").lower()
    if "sapi fpm-fcgi" in lower_body:
        return "php-fpm (FPM)"
    if "sapi apache2handler" in lower_body:
        return "apache mod_php"
    if "sapi cli-server" in lower_body:
        return "php built-in server (lab)"
    if "sapi cgi-fcgi" in lower_body:
        return "php-cgi / FPM"
    if "litespeed" in server:
        return "litespeed"
    if "apache" in server and version:
        return "apache (SAPI unconfirmed)"
    if "nginx" in server and version:
        return "nginx + PHP (SAPI unconfirmed)"
    if "php" in powered:
        return "unknown PHP SAPI"
    return "unknown"


def _request_with_tls_fallback(
    target: Target,
    url: str,
    *,
    timeout: float = 8.0,
) -> dict[str, Any]:
    response = request_once("GET", url, timeout=timeout, verify_tls=target.verify_tls)
    if (
        not response["ok"]
        and target.verify_tls
        and str(response.get("error") or "").startswith("TLS error")
    ):
        target.tls_verification_error = str(response["error"])
        target.verify_tls = False
        response = request_once("GET", url, timeout=timeout, verify_tls=False)
    return response


def _upgrade_target_to_https(target: Target, destination: str, path: str) -> bool:
    try:
        parsed = urlsplit(destination)
        port = parsed.port or 443
    except ValueError:
        return False
    if parsed.scheme.lower() != "https" or not parsed.hostname:
        return False
    if parsed.username or parsed.password or parsed.query or parsed.fragment:
        return False
    if parsed.hostname.lower() != target.host.lower():
        return False
    expected_path = (target.base_path + path).rstrip("/") or "/"
    actual_path = (parsed.path or "/").rstrip("/") or "/"
    if actual_path != expected_path:
        return False
    if not target.is_loopback and port not in allowed_target_ports():
        return False
    host_part = f"[{target.host}]" if ":" in target.host else target.host
    target.scheme = "https"
    target.port = port
    target.base_url = urlunsplit(("https", f"{host_part}:{port}", target.base_path, "", ""))
    target.verify_tls = not target.is_loopback
    target.tls_verification_error = ""
    return True


def check_reachability(target: Target, path: str) -> tuple[Check, dict[str, Any]]:
    requested_url = target.base_url + path
    url = requested_url
    response = _request_with_tls_fallback(target, url)
    if not response["ok"]:
        return (
            Check(
                id="reachability",
                title="Target reachability",
                status="fail",
                severity="info",
                summary="The target did not respond to a plain GET request.",
                evidence={
                    "url": url,
                    "error": response["error"],
                    "tls_error": target.tls_verification_error,
                    "duration_ms": response["elapsed_ms"],
                },
                recommendation="Confirm the URL, port, network route, and TLS configuration.",
                duration_ms=response["elapsed_ms"],
            ),
            {},
        )

    upgraded = False
    if target.scheme == "http":
        destination = _https_redirect(
            {
                "status": response["status"],
                "headers": response["headers"],
                "url": url,
            }
        )
        if destination and _upgrade_target_to_https(target, destination, path):
            original = (
                target.scheme,
                target.port,
                target.base_url,
                target.verify_tls,
                target.tls_verification_error,
            )
            upgraded_url = target.base_url + path
            upgraded_response = _request_with_tls_fallback(target, upgraded_url)
            if upgraded_response["ok"]:
                url = upgraded_url
                response = upgraded_response
                upgraded = True
            else:
                (
                    target.scheme,
                    target.port,
                    target.base_url,
                    target.verify_tls,
                    target.tls_verification_error,
                ) = original

    headers = response["headers"]
    body = response["body"]
    header_text = " ".join(f"{name}: {value}" for name, value in headers.items())
    version = extract_php_version(header_text + " " + body)
    sapi = infer_sapi(headers, body, version)
    meta = {
        "url": url,
        "requested_url": requested_url,
        "upgraded_to_https": upgraded,
        "status": response["status"],
        "server": headers.get("Server", ""),
        "x_powered_by": headers.get("X-Powered-By", ""),
        "content_type": headers.get("Content-Type", ""),
        "headers": headers,
        "set_cookie": response.get("set_cookie", []),
        "php_version": version,
        "sapi": sapi,
        "body_snippet": body[:600],
        "body_head": body[:4000],
        "body_truncated": response["body_truncated"],
        "tls_verification_error": target.tls_verification_error,
    }
    summary = f"Target responded with HTTP {response['status']} in {response['elapsed_ms']} ms."
    if upgraded:
        summary += " The plain HTTP endpoint was upgraded to its same-host HTTPS endpoint."
    if target.tls_verification_error:
        summary += " TLS certificate verification failed and is reported separately."
    return (
        Check(
            id="reachability",
            title="Target reachability",
            status="pass",
            severity="info",
            summary=summary,
            evidence={
                "url": url,
                "requested_url": requested_url,
                "upgraded_to_https": upgraded,
                "status": response["status"],
                "server": meta["server"],
                "x_powered_by": meta["x_powered_by"],
                "tls_error": target.tls_verification_error,
                "body_snippet": meta["body_snippet"],
            },
            duration_ms=response["elapsed_ms"],
        ),
        meta,
    )


def check_version(target: Target, meta: dict[str, Any]) -> Check:
    version = meta.get("php_version")
    spec = vulnerability_spec("php2shell")
    cves = vulnerability_cve_ids("php2shell")
    fixed_versions = fixed_release_versions("php2shell")
    assessment = assess_php_version(version, spec)
    return Check(
        id="version",
        title=f"{' / '.join(cves)} version exposure",
        status=assessment["status"],
        severity=assessment["severity"],
        summary=assessment["summary"],
        evidence={
            "php_version": version,
            "fixed_version": assessment["fixed_version"],
            "fixed_versions": fixed_versions,
            "affected_range": assessment["range"],
            "affected": assessment["affected"],
            "branch": assessment["branch"],
            "cves": cves,
            "source": "Server, X-Powered-By or response body",
            "caveat": "Distribution vendors can backport fixes without changing the upstream version. Verify the vendor advisory and restart workers.",
            "residual_risk": spec.get("recommendations", {}).get("residual"),
        },
        recommendation=assessment["recommendation"],
        confidence="medium",
    )


def check_upload_progress(target: Target, probe_path: str) -> tuple[Check, dict[str, Any]]:
    started = time.monotonic()
    sid = "vv" + secrets.token_hex(12)
    token = "vvprobe" + secrets.token_hex(8)
    boundary = "vulncult" + secrets.token_hex(8)
    body = multipart_body(
        fields=[("PHP_SESSION_UPLOAD_PROGRESS", token), ("PHPSESSID", sid)],
        files=[("vv_probe", "vv_probe.txt", b"VULNCULT_PROBE", "text/plain")],
        boundary=boundary,
    )
    url = target.base_url + probe_path
    response = request_once(
        "POST",
        url,
        headers={
            "Content-Type": f"multipart/form-data; boundary={boundary}",
            "Cookie": f"PHPSESSID={sid}",
        },
        data=body,
        timeout=10.0,
        verify_tls=target.verify_tls,
    )
    duration = int((time.monotonic() - started) * 1000)
    evidence: dict[str, Any] = {
        "url": url,
        "status": response["status"],
        "error": response["error"],
        "sid_reflected": sid in (response["body"] or ""),
        "set_cookie": response["headers"].get("Set-Cookie", ""),
        "body_snippet": (response["body"] or "")[:500],
        "probe_boundary": boundary,
    }
    if not response["ok"]:
        check = Check(
            id="upload_progress",
            title="session.upload_progress exposure",
            status="unknown",
            severity="info",
            summary="The upload-progress probe could not be completed.",
            evidence=evidence,
            recommendation="Retry from a network position that can reach the target.",
            duration_ms=duration,
        )
        return check, {"sid": sid, "accepted": False, "reflected": False}

    body_lower = (response["body"] or "").lower()
    status = response["status"] or 0
    disabled = "upload progress" in body_lower and (
        "disabled" in body_lower or "not enabled" in body_lower
    )
    blocked = status in (401, 403, 406, 429)
    reflected = sid in (response["body"] or "") or sid in evidence["set_cookie"]
    accepted = 0 < status < 500 and not blocked

    if disabled:
        check = Check(
            id="upload_progress",
            title="session.upload_progress exposure",
            status="pass",
            severity="info",
            summary="The target indicates that session.upload_progress is disabled.",
            evidence=evidence,
            recommendation="Keep session.upload_progress disabled unless an application requires it.",
            duration_ms=duration,
        )
    elif blocked:
        check = Check(
            id="upload_progress",
            title="session.upload_progress exposure",
            status="info",
            severity="info",
            summary=f"The probe was rejected with HTTP {status}; a WAF or auth layer may be present.",
            evidence=evidence,
            recommendation="Review the rejection reason and test only with authorization.",
            duration_ms=duration,
        )
    elif status >= 500:
        check = Check(
            id="upload_progress",
            title="session.upload_progress exposure",
            status="unknown",
            severity="info",
            summary=f"The target returned HTTP {status} during the upload-progress probe.",
            evidence=evidence,
            recommendation="Inspect server logs; a 5xx response is not a vulnerability confirmation.",
            duration_ms=duration,
        )
    elif reflected:
        check = Check(
            id="upload_progress",
            title="session.upload_progress exposure",
            status="warn",
            severity="high",
            summary=(
                "The target accepted the upload-progress field and reflected the "
                "attacker-controlled session ID. This is a session-state exposure indicator "
                "for the configured PHP advisory set."
            ),
            evidence=evidence,
            recommendation=(
                "Upgrade PHP. As an interim control set session.upload_progress.enabled=Off, "
                "session.use_only_cookies=On, and restart workers."
            ),
            duration_ms=duration,
        )
    elif accepted:
        check = Check(
            id="upload_progress",
            title="session.upload_progress exposure",
            status="info",
            severity="info",
            summary=(
                "The multipart probe was accepted, but session upload-progress state is not "
                "observable from the response. Treat this as inconclusive, not a confirmation."
            ),
            evidence=evidence,
            recommendation=(
                "Confirm from server configuration whether session.upload_progress.enabled is On. "
                "Patch PHP regardless."
            ),
            duration_ms=duration,
        )
    else:
        check = Check(
            id="upload_progress",
            title="session.upload_progress exposure",
            status="unknown",
            severity="info",
            summary=f"The probe returned HTTP {status}; exposure could not be determined.",
            evidence=evidence,
            recommendation="Check the endpoint path and server configuration.",
            duration_ms=duration,
        )
    return check, {"sid": sid, "accepted": accepted, "reflected": reflected}


def check_session_id_injection(target: Target, probe_path: str) -> Check:
    started = time.monotonic()
    sid = "vv" + secrets.token_hex(12)
    url = target.base_url + probe_path
    response = request_once(
        "POST",
        url,
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        data=f"PHPSESSID={sid}",
        timeout=8.0,
        verify_tls=target.verify_tls,
    )
    duration = int((time.monotonic() - started) * 1000)
    body = response["body"] or ""
    set_cookie = response["headers"].get("Set-Cookie", "")
    reflected = sid in body or sid in set_cookie
    evidence = {
        "url": url,
        "status": response["status"],
        "sid_reflected": sid in body,
        "set_cookie": set_cookie,
        "body_snippet": body[:500],
        "error": response["error"],
    }
    if not response["ok"]:
        return Check(
            id="session_id_injection",
            title="Session ID injection via POST body",
            status="unknown",
            severity="info",
            summary="The session-ID probe could not be completed.",
            evidence=evidence,
            recommendation="Retry from a reachable network position.",
            duration_ms=duration,
        )
    if reflected:
        return Check(
            id="session_id_injection",
            title="Session ID injection via POST body",
            status="warn",
            severity="high",
            summary=(
                "The target accepted a PHPSESSID supplied in the POST body and reflected or "
                "used it. This indicates session.use_only_cookies is disabled or bypassable."
            ),
            evidence=evidence,
            recommendation=(
                "Set session.use_only_cookies=On and session.use_strict_mode=On. "
                "Apply the PHP patch and restart workers."
            ),
            duration_ms=duration,
        )
    return Check(
        id="session_id_injection",
        title="Session ID injection via POST body",
        status="pass",
        severity="info",
        summary="The target did not reflect or visibly accept a POST-body session ID.",
        evidence=evidence,
        recommendation="Keep session.use_only_cookies=On.",
        duration_ms=duration,
    )


def check_session_exposure(target: Target, meta: dict[str, Any]) -> Check:
    spec = vulnerability_spec("php2shell")
    assessment = assess_php_version(meta.get("php_version"), spec)
    sapi_family = classify_sapi(str(meta.get("sapi", "")))
    cookies = [str(cookie) for cookie in meta.get("set_cookie", [])]
    php_cookies = [cookie for cookie in cookies if "phpsessid" in cookie.lower()]
    body_signal = "phpsessid" in str(meta.get("body_head", "")).lower()
    observed = bool(php_cookies) or body_signal
    flags = {
        "secure": any("secure" in cookie.lower() for cookie in php_cookies),
        "httponly": any("httponly" in cookie.lower() for cookie in php_cookies),
        "samesite": any("samesite" in cookie.lower() for cookie in php_cookies),
    }
    evidence = {
        "php_session_observed": observed,
        "php_cookies": php_cookies,
        "body_signal": body_signal,
        "flags": flags,
        "sapi_family": sapi_family,
        "affected": assessment["affected"],
    }
    if observed and assessment["status"] == "fail" and sapi_family == "fpm":
        return Check(
            id="session_exposure",
            title="PHP session state exposure",
            status="warn",
            severity="high",
            summary=(
                "A PHP session is observable on an affected FPM deployment. This matches the "
                "conditions required for the published worker-state chain; it is not an exploit confirmation."
            ),
            evidence=evidence,
            recommendation=str(
                spec.get("recommendations", {}).get(
                    "interim",
                    "Restrict multipart request bodies, disable session.upload_progress where possible, and patch PHP.",
                )
            ),
        )
    if observed:
        return Check(
            id="session_exposure",
            title="PHP session state exposure",
            status="info",
            severity="info",
            summary=(
                "A PHP session is observable. Session-dependent chains may apply even when the "
                "runtime version is fixed or the SAPI is not FPM."
            ),
            evidence=evidence,
            recommendation="Review session cookie flags and application-level file-inclusion sinks.",
        )
    return Check(
        id="session_exposure",
        title="PHP session state exposure",
        status="info",
        severity="info",
        summary=(
            "No PHP session cookie was observed on the scanned path. This does not rule out "
            "session use on other endpoints."
        ),
        evidence=evidence,
        recommendation="Confirm session usage from application behavior or server configuration.",
    )


def classify_sapi(sapi: str) -> str:
    lowered = (sapi or "").lower()
    if "mod_php" in lowered or "apache2handler" in lowered:
        return "mod_php"
    if "fpm" in lowered or "cgi" in lowered or "litespeed" in lowered:
        return "fpm"
    return "unknown"


def check_deployment(target: Target, meta: dict[str, Any]) -> Check:
    version = meta.get("php_version")
    sapi = meta.get("sapi", "unknown")
    spec = vulnerability_spec("php2shell")
    assessment = assess_php_version(version, spec)
    cves = vulnerability_cve_ids("php2shell")
    session_observed = any("phpsessid" in str(cookie).lower() for cookie in meta.get("set_cookie", []))
    session_observed = session_observed or "phpsessid" in str(meta.get("body_head", "")).lower()
    evidence = {
        "php_version": version,
        "sapi": sapi,
        "sapi_family": classify_sapi(sapi),
        "php_session_observed": session_observed,
        "affected": assessment["affected"],
        "affected_range": assessment["range"],
        "fixed_version": assessment["fixed_version"],
        "cves": cves,
    }
    if assessment["status"] == "pass":
        return Check(
            id="deployment",
            title="SAPI and deployment exposure",
            status="pass",
            severity="info",
            summary=f"PHP {version} on {sapi} is at or above the configured fixed release.",
            evidence=evidence,
            recommendation=str(
                spec.get("recommendations", {}).get(
                    "fixed", "Keep PHP updated and confirm every worker is running the patched binary."
                )
            ),
        )
    if assessment["status"] == "unknown":
        return Check(
            id="deployment",
            title="SAPI and deployment exposure",
            status="unknown",
            severity="info",
            summary="The PHP version could not be identified, so deployment exposure is unconfirmed.",
            evidence=evidence,
            recommendation="Confirm the runtime version and SAPI from server inventory or phpinfo.",
        )
    risk_key = classify_sapi(sapi)
    risks = spec.get("deployment_risks", {})
    risk = risks.get(risk_key) or risks.get("unknown", {})
    severity = str(risk.get("severity", "high"))
    summary = str(risk.get("summary", "Affected PHP was detected; treat the deployment as exposed."))
    if risk_key == "fpm":
        summary += (
            " A PHP session cookie was observed on this path."
            if session_observed
            else " Session use was not observed on this path, but other endpoints may still start sessions."
        )
    return Check(
        id="deployment",
        title="SAPI and deployment exposure",
        status="fail" if severity == "critical" else "warn",
        severity=severity,
        summary=summary,
        evidence=evidence,
        recommendation=str(risk.get("recommendation", assessment["recommendation"])),
        confidence="medium",
    )


def _get_header(headers: dict[str, str], name: str) -> str:
    wanted = name.lower()
    for key, value in headers.items():
        if key.lower() == wanted:
            return value
    return ""


RESTRICTED_STATUSES = {401, 403, 407, 429, 502, 503, 504}
CHALLENGE_HEADERS = ("cf-mitigated", "x-sucuri-id", "x-akamai-transformed", "x-vercel-mitigated", "x-amzn-waf-action")
CHALLENGE_MARKERS = (
    "just a moment",
    "attention required! | cloudflare",
    "request unsuccessful. incapsula",
    "_cf_chl_opt",
    "vercel security checkpoint",
    "ddos-guard",
    "sucuri website firewall",
)


def _restricted_reason(status: Any, headers: dict[str, str] | None = None, body: str = "") -> str:
    try:
        code = int(status or 0)
    except (TypeError, ValueError):
        code = 0
    for name in CHALLENGE_HEADERS:
        if _get_header(headers or {}, name):
            return f"challenge header {name}"
    if code in RESTRICTED_STATUSES:
        return f"HTTP {code}"
    text = str(body or "").lower()
    if any(marker in text for marker in CHALLENGE_MARKERS):
        return "challenge page"
    return ""


# ---------------------------------------------------------------------------
# "Does this path really exist?"  Many sites answer every unknown URL with the
# same page (SPA fallback, custom 404 with HTTP 200, WAF challenge). Checks that
# probe for files or endpoints compare each answer with what this site returns
# for a path that cannot exist, so look-alike answers are not reported.
# ---------------------------------------------------------------------------

_MISSING_CACHE: dict[str, tuple[float, dict[str, Any]]] = {}
_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)


def _page_title(body: str) -> str:
    match = _TITLE_RE.search(body or "")
    return re.sub(r"\s+", " ", match.group(1)).strip().lower()[:200] if match else ""


def missing_fingerprint(target: Target) -> dict[str, Any]:
    """How this site answers a URL that cannot exist (cached briefly per site)."""
    key = target.base_url
    cached = _MISSING_CACHE.get(key)
    if cached and time.monotonic() - cached[0] < 300:
        return cached[1]
    probes = []
    for suffix in ("", ".json"):
        resp = request_once(
            "GET",
            f"{target.base_url}/vv-missing-{secrets.token_hex(6)}{suffix}",
            timeout=4.0,
            verify_tls=target.verify_tls,
        )
        body = resp.get("body") or ""
        probes.append({"status": resp.get("status"), "length": len(body), "title": _page_title(body)})
    _MISSING_CACHE[key] = (time.monotonic(), {"probes": probes})
    return {"probes": probes}


def looks_missing(target: Target, resp: dict[str, Any]) -> bool:
    """True when a response is a not-found, a challenge, or the site's catch-all page."""
    if not resp.get("ok"):
        return True
    status = int(resp.get("status") or 0)
    body = resp.get("body") or ""
    if status in (404, 410) or status >= 500:
        return True
    if _restricted_reason(status, resp.get("headers"), body[:4000]):
        return True
    title = _page_title(body)
    for probe in missing_fingerprint(target)["probes"]:
        if probe["status"] != status:
            continue
        if title and title == probe["title"]:
            return True
        longest = max(probe["length"], len(body), 1)
        if abs(probe["length"] - len(body)) / longest < 0.08:
            return True
    return False


def looks_like_html(resp: dict[str, Any]) -> bool:
    content_type = (_get_header(resp.get("headers") or {}, "Content-Type") or "").lower()
    head = (resp.get("body") or "")[:400].lstrip().lower()
    return "text/html" in content_type or head.startswith("<!doctype html") or head.startswith("<html")


def _mask_secret(value: str) -> str:
    value = value.strip()
    if len(value) <= 10:
        return value[:2] + "…"
    return f"{value[:6]}…{value[-4:]}"


def _redirect_elsewhere(target: Target, meta: dict[str, Any]) -> str:
    """The origin a redirect sends visitors to, when it is a different host."""
    try:
        status = int(meta.get("status") or 0)
    except (TypeError, ValueError):
        return ""
    if status not in {301, 302, 303, 307, 308}:
        return ""
    location = _get_header(meta.get("headers") or {}, "Location")
    if not location:
        return ""
    destination = urlsplit(urljoin(str(meta.get("url") or ""), location))
    if not destination.hostname or destination.hostname.lower() == (target.host or "").lower():
        return ""
    return f"{destination.scheme}://{destination.netloc}"


def _https_redirect(meta: dict[str, Any]) -> str:
    try:
        status = int(meta.get("status") or 0)
    except (TypeError, ValueError):
        return ""
    if status not in {301, 302, 303, 307, 308}:
        return ""
    location = _get_header(meta.get("headers") or {}, "Location")
    if not location:
        return ""
    destination = urljoin(str(meta.get("url") or ""), location)
    return destination if urlsplit(destination).scheme.lower() == "https" else ""


def check_tls(target: Target, meta: dict[str, Any]) -> Check:
    if target.scheme == "https":
        return Check(
            id="tls",
            title="Encrypted transport",
            status="pass",
            severity="info",
            summary="The target is served over HTTPS.",
            evidence={"scheme": target.scheme, "certificate_verified": target.verify_tls},
            recommendation="Keep TLS termination patched and disable legacy protocol versions.",
        )
    destination = _https_redirect(meta)
    if destination:
        return Check(
            id="tls",
            title="Encrypted transport",
            status="warn",
            severity="low",
            summary="The plain HTTP endpoint redirects to HTTPS.",
            evidence={
                "scheme": target.scheme,
                "url": meta.get("url", ""),
                "redirect": destination,
            },
            recommendation="Keep the redirect and enable HSTS on the HTTPS endpoint.",
        )
    return Check(
        id="tls",
        title="Encrypted transport",
        status="fail",
        severity="high",
        summary="The target is served over plain HTTP; traffic can be intercepted or modified.",
        evidence={"scheme": target.scheme, "url": meta.get("url", "")},
        recommendation="Redirect all HTTP traffic to HTTPS and enable HSTS on the secure endpoint.",
    )


def check_hsts(target: Target, meta: dict[str, Any]) -> Check:
    headers = meta.get("headers") or {}
    value = _get_header(headers, "Strict-Transport-Security")
    if target.scheme != "https":
        return Check(
            id="hsts",
            title="HTTP Strict Transport Security",
            status="info",
            severity="info",
            summary="HSTS is not applicable because the target is not served over HTTPS.",
            evidence={"scheme": target.scheme, "value": value},
            recommendation="Serve the target over HTTPS before enabling HSTS.",
        )
    if not value:
        return Check(
            id="hsts",
            title="HTTP Strict Transport Security",
            status="warn",
            severity="medium",
            summary="The HTTPS response does not set Strict-Transport-Security.",
            evidence={"value": ""},
            recommendation="Add Strict-Transport-Security with a max-age of at least six months.",
        )
    match = re.search(r"max-age=(\d+)", value, re.IGNORECASE)
    age = int(match.group(1)) if match else 0
    includes_subdomains = "includesubdomains" in value.lower()
    if age >= 15552000 and includes_subdomains:
        return Check(
            id="hsts",
            title="HTTP Strict Transport Security",
            status="pass",
            severity="info",
            summary="HSTS is enabled with a six-month or longer max-age.",
            evidence={"value": value, "max_age": age, "include_subdomains": True},
            recommendation="Keep the policy in place and consider preloading the domain.",
        )
    if age >= 15552000:
        return Check(
            id="hsts",
            title="HTTP Strict Transport Security",
            status="warn",
            severity="low",
            summary="HSTS is enabled, but subdomains are not included.",
            evidence={"value": value, "max_age": age, "include_subdomains": False},
            recommendation="Add includeSubDomains once every subdomain is HTTPS-only.",
        )
    return Check(
        id="hsts",
        title="HTTP Strict Transport Security",
        status="warn",
        severity="medium",
        summary="HSTS is present but its max-age is shorter than six months.",
        evidence={"value": value, "max_age": age},
        recommendation="Increase max-age to at least 15552000 seconds.",
    )


def _weak_header(name: str, value: str) -> str:
    lowered = (value or "").strip().lower()
    if name == "Content-Security-Policy":
        if "unsafe-inline" in lowered or "unsafe-eval" in lowered:
            return "allows unsafe-inline or unsafe-eval"
    elif name == "X-Frame-Options":
        if lowered not in {"deny", "sameorigin"}:
            return "is not DENY or SAMEORIGIN"
    elif name == "X-Content-Type-Options":
        if lowered != "nosniff":
            return "is not nosniff"
    elif name == "Referrer-Policy":
        if lowered not in {
            "no-referrer",
            "same-origin",
            "strict-origin",
            "strict-origin-when-cross-origin",
        }:
            return "uses a permissive policy"
    elif name == "Permissions-Policy" and not lowered:
        return "is empty"
    return ""


TLS_PROBE_VERSIONS = (
    ("TLS 1.3", ssl.TLSVersion.TLSv1_3),
    ("TLS 1.2", ssl.TLSVersion.TLSv1_2),
    ("TLS 1.1", ssl.TLSVersion.TLSv1_1),
    ("TLS 1.0", ssl.TLSVersion.TLSv1),
)
LEGACY_TLS_VERSIONS = {"TLS 1.0", "TLS 1.1"}


def _budget_timeout(default: float) -> float | None:
    budget = getattr(_BUDGET_STATE, "current", None)
    if budget is None:
        return default
    remaining = budget.deadline - time.monotonic()
    if remaining <= 0:
        return None
    return min(default, max(0.1, remaining))


def _probe_tls_version(
    ip: str,
    port: int,
    host: str,
    version: ssl.TLSVersion,
    timeout: float,
) -> tuple[bool, str]:
    try:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        context.minimum_version = version
        context.maximum_version = version
        try:
            context.set_ciphers("DEFAULT:@SECLEVEL=0")
        except ssl.SSLError:
            pass
        with socket.create_connection((ip, port), timeout=timeout) as raw:
            with context.wrap_socket(raw, server_hostname=host) as tls:
                return True, tls.version() or "unknown"
    except (OSError, ssl.SSLError, ValueError) as exc:
        return False, str(exc)


def check_tls_protocols(target: Target) -> Check:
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
    accepted: list[str] = []
    errors: dict[str, str] = {}
    probed_ip = ""
    deadline_hit = False
    for ip in target.ips[:4]:
        probed_ip = ip
        for label, version in TLS_PROBE_VERSIONS:
            timeout = _budget_timeout(4.0)
            if timeout is None:
                errors["deadline"] = "scan deadline exceeded"
                deadline_hit = True
                break
            ok, detail = _probe_tls_version(ip, target.port, target.host, version, timeout)
            if ok:
                accepted.append(label)
            else:
                errors.setdefault(label, detail[:200])
        if accepted or deadline_hit:
            break
    if not accepted:
        stopped = deadline_hit
        return Check(
            id="tls_protocols",
            title="TLS protocol support",
            status="unknown",
            severity="info",
            summary=(
                "TLS protocol probing stopped at the scan deadline."
                if stopped
                else "No TLS protocol version could be negotiated."
            ),
            evidence={"ip": probed_ip, "errors": errors},
            recommendation=(
                "Rerun the scan to complete the protocol matrix."
                if stopped
                else "Confirm that the endpoint is reachable from the scanner and accepts TLS."
            ),
            confidence="low",
        )
    legacy = [label for label in accepted if label in LEGACY_TLS_VERSIONS]
    if legacy:
        return Check(
            id="tls_protocols",
            title="TLS protocol support",
            status="fail",
            severity="high",
            summary="The endpoint still accepts legacy " + ", ".join(legacy) + ".",
            evidence={"ip": probed_ip, "accepted": accepted, "errors": errors},
            recommendation="Disable TLS 1.0 and TLS 1.1 and require TLS 1.2 or newer.",
            confidence="medium",
        )
    if deadline_hit:
        return Check(
            id="tls_protocols",
            title="TLS protocol support",
            status="unknown",
            severity="info",
            summary="TLS protocol probing stopped at the scan deadline.",
            evidence={"ip": probed_ip, "accepted": accepted, "errors": errors},
            recommendation="Rerun the scan to complete the protocol matrix.",
            confidence="low",
        )
    summary = "Accepted TLS versions: " + ", ".join(accepted) + "."
    if "TLS 1.3" not in accepted:
        summary += " TLS 1.3 was not accepted."
    return Check(
        id="tls_protocols",
        title="TLS protocol support",
        status="pass",
        severity="info",
        summary=summary,
        evidence={"ip": probed_ip, "accepted": accepted, "errors": errors},
        recommendation="Require TLS 1.2 or newer and keep legacy protocol versions disabled.",
        confidence="medium",
    )


def check_tls_certificate(target: Target) -> Check:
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
    if target.tls_verification_error:
        return Check(
            id="tls_certificate",
            title="TLS certificate posture",
            status="fail",
            severity="high",
            summary="The HTTPS certificate could not be verified.",
            evidence={
                "error": target.tls_verification_error,
                "host": target.host,
                "ips": target.ips,
                "verified": False,
            },
            recommendation=(
                "Install a certificate that matches the hostname and chains to a trusted "
                "certificate authority before exposing the service."
            ),
        )
    context = ssl.create_default_context()
    if not target.verify_tls:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    last_error = ""
    budget = getattr(_BUDGET_STATE, "current", None)
    for ip in target.ips:
        remaining = None
        if budget is not None:
            remaining = budget.deadline - time.monotonic()
            if remaining <= 0:
                last_error = "scan deadline exceeded"
                break
        timeout = 6.0 if remaining is None else min(6.0, max(0.1, remaining))
        try:
            with socket.create_connection((ip, target.port), timeout=timeout) as raw:
                with context.wrap_socket(raw, server_hostname=target.host) as tls:
                    certificate = tls.getpeercert() or {}
                    protocol = tls.version() or "unknown"
                    cipher = tls.cipher() or ("unknown", "", 0)
                    cipher_name, _, cipher_bits = cipher
                    expires_at = certificate.get("notAfter")
                    expires_in = None
                    if expires_at:
                        try:
                            expires_in = int(
                                (ssl.cert_time_to_seconds(expires_at) - time.time()) // 86400
                            )
                        except (TypeError, ValueError):
                            expires_in = None
                    evidence = {
                        "ip": ip,
                        "protocol": protocol,
                        "cipher": cipher_name,
                        "cipher_bits": cipher_bits,
                        "verified": target.verify_tls,
                        "expires_at": expires_at,
                        "expires_in_days": expires_in,
                        "subject": certificate.get("subject", ()),
                        "issuer": certificate.get("issuer", ()),
                        "subject_alt_names": certificate.get("subjectAltName", ()),
                    }
                    if protocol in {"SSLv2", "SSLv3", "TLSv1", "TLSv1.1"}:
                        return Check(
                            id="tls_certificate",
                            title="TLS certificate posture",
                            status="fail",
                            severity="high",
                            summary=f"The endpoint negotiated legacy {protocol}.",
                            evidence=evidence,
                            recommendation="Disable legacy protocol versions and require TLS 1.2 or newer.",
                        )
                    if expires_in is not None and expires_in < 0:
                        return Check(
                            id="tls_certificate",
                            title="TLS certificate posture",
                            status="fail",
                            severity="high",
                            summary="The TLS certificate has expired.",
                            evidence=evidence,
                            recommendation="Renew and deploy the certificate immediately.",
                        )
                    if cipher_bits and cipher_bits < 128:
                        return Check(
                            id="tls_certificate",
                            title="TLS certificate posture",
                            status="fail",
                            severity="high",
                            summary=f"The endpoint negotiated a weak cipher ({cipher_name}).",
                            evidence=evidence,
                            recommendation="Disable weak ciphers and prefer AEAD suites.",
                        )
                    if expires_in is not None and expires_in < 30:
                        return Check(
                            id="tls_certificate",
                            title="TLS certificate posture",
                            status="warn",
                            severity="medium",
                            summary=f"The TLS certificate expires in {expires_in} days.",
                            evidence=evidence,
                            recommendation="Renew the certificate before it expires.",
                        )
                    summary = f"TLS certificate is valid ({protocol}"
                    if expires_in is not None:
                        summary += f", expires in {expires_in} days"
                    summary += ")."
                    return Check(
                        id="tls_certificate",
                        title="TLS certificate posture",
                        status="pass",
                        severity="info",
                        summary=summary,
                        evidence=evidence,
                        recommendation="Keep certificate renewal and protocol policy automated.",
                    )
        except (OSError, ssl.SSLError) as exc:
            last_error = str(exc)
    return Check(
        id="tls_certificate",
        title="TLS certificate posture",
        status="unknown",
        severity="info",
        summary="The TLS certificate could not be inspected.",
        evidence={"error": last_error, "ips": target.ips},
        recommendation="Confirm that the HTTPS endpoint is reachable from the scanner.",
    )


def check_security_headers(target: Target, meta: dict[str, Any]) -> Check:
    redirect = _https_redirect(meta) if target.scheme != "https" else ""
    if redirect:
        return Check(
            id="security_headers",
            title="Security header baseline",
            status="info",
            severity="info",
            summary="Security headers were not evaluated on the redirecting HTTP response.",
            evidence={"redirect": redirect, "scheme": target.scheme},
            recommendation="Review the header policy on the HTTPS endpoint.",
        )
    headers = meta.get("headers") or {}
    recommended = [
        ("Content-Security-Policy", "Define a restrictive Content-Security-Policy."),
        ("X-Frame-Options", "Set X-Frame-Options to DENY or SAMEORIGIN."),
        ("X-Content-Type-Options", "Set X-Content-Type-Options to nosniff."),
        ("Referrer-Policy", "Set Referrer-Policy to strict-origin-when-cross-origin or stricter."),
        ("Permissions-Policy", "Disable browser features the application does not use."),
    ]
    if target.scheme == "https":
        recommended.insert(1, ("Strict-Transport-Security", "Enable HSTS on every HTTPS response."))
    present: list[str] = []
    missing: list[str] = []
    weak: dict[str, str] = {}
    values: dict[str, str] = {}
    for name, _ in recommended:
        value = _get_header(headers, name)
        if value:
            present.append(name)
            values[name] = value
            problem = _weak_header(name, value)
            if problem:
                weak[name] = problem
        else:
            missing.append(name)
    recs = {name: rec for name, rec in recommended}
    missing_count = len(missing)
    total = len(recommended)
    if missing_count == 0 and not weak:
        status, severity = "pass", "info"
        summary = f"All {total} recommended security headers are present with acceptable values."
    elif missing_count > 2:
        status, severity = "fail", "medium"
        summary = f"{missing_count} of {total} recommended security headers are missing."
    elif missing_count:
        status, severity = "warn", "low"
        summary = f"{missing_count} of {total} recommended security headers are missing."
    else:
        status, severity = "warn", "low"
        summary = f"{len(weak)} of {total} security headers use weak values."
    recommendations = [recs[name] for name in missing[:3]]
    recommendations.extend(
        f"Strengthen {name}: {problem}." for name, problem in list(weak.items())[:2]
    )
    recommendation = " ".join(recommendations) or "Keep header policies reviewed as the app changes."
    return Check(
        id="security_headers",
        title="Security header baseline",
        status=status,
        severity=severity,
        summary=summary,
        evidence={"present": present, "missing": missing, "weak": weak, "values": values},
        recommendation=recommendation,
    )


SESSION_COOKIE_MARKERS = ("session", "sess", "sid", "auth", "login", "jwt", "remember")
CSRF_COOKIE_MARKERS = ("csrf", "xsrf")


def _session_cookie(name: str) -> bool:
    lowered = (name or "").lower()
    if any(marker in lowered for marker in CSRF_COOKIE_MARKERS):
        return False
    return any(marker in lowered for marker in SESSION_COOKIE_MARKERS)


def check_cookies(target: Target, meta: dict[str, Any]) -> Check:
    raw_cookies = meta.get("set_cookie") or []
    if not raw_cookies:
        return Check(
            id="cookies",
            title="Cookie security attributes",
            status="info",
            severity="info",
            summary="No cookies were set by the landing page.",
            evidence={"cookies": []},
            recommendation="Apply Secure, HttpOnly and SameSite to every session cookie.",
        )
    cookies: list[dict[str, Any]] = []
    insecure_secure: list[str] = []
    insecure_http_only: list[str] = []
    missing_same_site: list[str] = []
    other_secure: list[str] = []
    other_same_site: list[str] = []
    for raw in raw_cookies:
        parts = [part.strip() for part in str(raw).split(";")]
        if not parts or not parts[0]:
            continue
        name = parts[0].split("=", 1)[0].strip() or "unnamed"
        flags = {part.lower() for part in parts[1:]}
        secure = "secure" in flags
        http_only = "httponly" in flags
        same_site = next((part for part in flags if part.startswith("samesite=")), "")
        session_like = _session_cookie(name)
        cookies.append(
            {
                "name": name,
                "secure": secure,
                "http_only": http_only,
                "same_site": same_site.split("=", 1)[1] if "=" in same_site else "",
                "session_like": session_like,
            }
        )
        if target.scheme == "https" and not secure:
            (insecure_secure if session_like else other_secure).append(name)
        if not http_only and session_like:
            insecure_http_only.append(name)
        if not same_site:
            (missing_same_site if session_like else other_same_site).append(name)
    if insecure_secure or insecure_http_only:
        problems = []
        if insecure_secure:
            problems.append(f"missing Secure on {', '.join(insecure_secure)}")
        if insecure_http_only:
            problems.append(f"missing HttpOnly on {', '.join(insecure_http_only)}")
        status, severity = "fail", "medium"
        summary = "Session cookies lack protections: " + "; ".join(problems) + "."
    elif missing_same_site:
        status, severity = "warn", "low"
        summary = "Session cookies are missing an explicit SameSite attribute: " + ", ".join(missing_same_site) + "."
    elif other_secure or other_same_site:
        status, severity = "info", "info"
        details = []
        if other_secure:
            details.append(f"missing Secure on {', '.join(other_secure)}")
        if other_same_site:
            details.append(f"missing SameSite on {', '.join(other_same_site)}")
        summary = "Non-session cookies also lack protections: " + "; ".join(details) + "."
    else:
        status, severity = "pass", "info"
        summary = "All cookies set on the landing page use Secure, HttpOnly and SameSite."
    return Check(
        id="cookies",
        title="Cookie security attributes",
        status=status,
        severity=severity,
        summary=summary,
        evidence={
            "cookies": cookies,
            "non_session_issues": {"secure": other_secure, "same_site": other_same_site},
            "values_redacted": True,
        },
        recommendation="Set Secure, HttpOnly and SameSite=Lax or Strict on session cookies.",
    )


def check_cors(target: Target, path: str) -> Check:
    origin = "https://scanner.vulncult.invalid"
    url = target.base_url + path
    response = request_once(
        "GET",
        url,
        headers={"Origin": origin, "Accept": "text/html,application/xhtml+xml,*/*"},
        timeout=8.0,
        verify_tls=target.verify_tls,
    )
    if not response["ok"]:
        return Check(
            id="cors",
            title="Cross-origin resource sharing policy",
            status="unknown",
            severity="info",
            summary="The CORS probe could not be completed.",
            evidence={"url": url, "error": response["error"]},
            recommendation="Retry from a reachable network position.",
            duration_ms=response["elapsed_ms"],
        )
    restricted = _restricted_reason(
        response["status"], response["headers"], response.get("body", "")
    )
    if restricted:
        return Check(
            id="cors",
            title="Cross-origin resource sharing policy",
            status="unknown",
            severity="info",
            summary=(
                f"The CORS probe hit an access-control or challenge response ({restricted}); "
                "no CORS conclusion was drawn."
            ),
            evidence={"url": url, "status": response["status"], "reason": restricted},
            recommendation="Retry without a WAF challenge or authentication gate.",
            duration_ms=response["elapsed_ms"],
        )
    acao = _get_header(response["headers"], "Access-Control-Allow-Origin")
    acac = _get_header(response["headers"], "Access-Control-Allow-Credentials")
    evidence = {"url": url, "origin_sent": origin, "allow_origin": acao, "allow_credentials": acac}
    if not acao:
        return Check(
            id="cors",
            title="Cross-origin resource sharing policy",
            status="pass",
            severity="info",
            summary="No permissive CORS headers were returned for an external origin.",
            evidence=evidence,
            recommendation="Keep CORS allowlists narrow and never reflect arbitrary origins.",
            duration_ms=response["elapsed_ms"],
        )
    if acao == origin and acac.lower() == "true":
        return Check(
            id="cors",
            title="Cross-origin resource sharing policy",
            status="fail",
            severity="high",
            summary="The target reflects an arbitrary origin while allowing credentials.",
            evidence=evidence,
            recommendation="Use a strict allowlist and never combine reflected origins with credentials.",
            duration_ms=response["elapsed_ms"],
        )
    if acao == origin:
        return Check(
            id="cors",
            title="Cross-origin resource sharing policy",
            status="warn",
            severity="high",
            summary="The target reflects an arbitrary request origin in CORS responses.",
            evidence=evidence,
            recommendation="Replace runtime reflection with a fixed allowlist of trusted origins.",
            duration_ms=response["elapsed_ms"],
        )
    if acao == "*" and acac.lower() == "true":
        return Check(
            id="cors",
            title="Cross-origin resource sharing policy",
            status="warn",
            severity="low",
            summary=(
                "The target combines a wildcard CORS origin with credentials. "
                "Browsers reject this combination, so it is a configuration defect rather "
                "than a working credentialed bypass."
            ),
            evidence=evidence,
            recommendation="Use a fixed origin allowlist whenever credentials are enabled.",
            duration_ms=response["elapsed_ms"],
        )
    if acao == "*":
        return Check(
            id="cors",
            title="Cross-origin resource sharing policy",
            status="warn",
            severity="low",
            summary="The target allows any origin for this resource.",
            evidence=evidence,
            recommendation="Use a fixed allowlist unless the resource is intentionally public.",
            duration_ms=response["elapsed_ms"],
        )
    return Check(
        id="cors",
        title="Cross-origin resource sharing policy",
        status="pass",
        severity="info",
        summary=f"The target returned a restricted CORS origin ({acao}).",
        evidence=evidence,
        recommendation="Review the allowlist whenever origins or authentication change.",
        duration_ms=response["elapsed_ms"],
    )


def check_http_methods(target: Target, path: str) -> Check:
    url = target.base_url + path
    response = request_once("OPTIONS", url, timeout=6.0, verify_tls=target.verify_tls)
    allow = _get_header(response["headers"], "Allow")
    evidence = {"url": url, "status": response["status"], "allow": allow, "error": response["error"]}
    if not response["ok"]:
        return Check(
            id="http_methods",
            title="HTTP method exposure",
            status="unknown",
            severity="info",
            summary="The OPTIONS probe could not be completed.",
            evidence=evidence,
            recommendation="Retry from a reachable network position.",
            duration_ms=response["elapsed_ms"],
        )
    restricted = _restricted_reason(
        response["status"], response["headers"], response.get("body", "")
    )
    if restricted:
        return Check(
            id="http_methods",
            title="HTTP method exposure",
            status="unknown",
            severity="info",
            summary=(
                f"The OPTIONS probe hit an access-control or challenge response ({restricted}); "
                "no method conclusion was drawn."
            ),
            evidence={**evidence, "reason": restricted},
            recommendation="Retry without a WAF challenge or authentication gate.",
            duration_ms=response["elapsed_ms"],
        )
    methods = [method.strip().upper() for method in allow.split(",") if method.strip()]
    if "TRACE" in methods:
        return Check(
            id="http_methods",
            title="HTTP method exposure",
            status="warn",
            severity="medium",
            summary="The server advertises the TRACE method.",
            evidence={**evidence, "methods": methods},
            recommendation="Disable TRACE at the web server or edge proxy.",
            duration_ms=response["elapsed_ms"],
        )
    if methods:
        return Check(
            id="http_methods",
            title="HTTP method exposure",
            status="pass",
            severity="info",
            summary="Advertised methods: " + ", ".join(methods) + ".",
            evidence={**evidence, "methods": methods},
            recommendation="Disable methods the application does not require.",
            duration_ms=response["elapsed_ms"],
        )
    return Check(
        id="http_methods",
        title="HTTP method exposure",
        status="info",
        severity="info",
        summary="The OPTIONS response did not advertise an Allow header.",
        evidence=evidence,
        recommendation="Verify the edge proxy restricts unused HTTP methods.",
        duration_ms=response["elapsed_ms"],
    )


def check_server_disclosure(target: Target, meta: dict[str, Any]) -> Check:
    headers = meta.get("headers") or {}
    banners: dict[str, str] = {}
    for name in ("Server", "X-Powered-By", "X-AspNet-Version", "X-Generator"):
        value = _get_header(headers, name)
        if value:
            banners[name] = value
    if banners:
        return Check(
            id="server_disclosure",
            title="Technology banner disclosure",
            status="warn",
            severity="low",
            summary="Response headers disclose technology details: " + ", ".join(banners) + ".",
            evidence={"banners": banners},
            recommendation="Remove version banners at the server or reverse proxy.",
        )
    return Check(
        id="server_disclosure",
        title="Technology banner disclosure",
        status="pass",
        severity="info",
        summary="No obvious server or framework version banners were returned.",
        evidence={"banners": {}},
        recommendation="Keep banner suppression enabled after upgrades.",
    )


def _looks_like_directory_index(body: str) -> bool:
    return bool(
        re.search(r"<title>\s*index of", body, re.IGNORECASE)
        or re.search(r"directory listing for", body, re.IGNORECASE)
        or re.search(r"\[to parent directory\]", body, re.IGNORECASE)
    )


def check_directory_listing(target: Target, meta: dict[str, Any]) -> Check:
    body = (meta.get("body_head") or meta.get("body_snippet") or "")
    exposed: list[dict[str, str]] = []
    if _looks_like_directory_index(body):
        exposed.append({"url": meta.get("url", ""), "body_snippet": body[:500]})
    common_paths = ["/uploads/", "/files/", "/backups/", "/assets/"]
    for path in common_paths:
        url = target.base_url + path
        response = request_once("GET", url, timeout=5.0, verify_tls=target.verify_tls)
        if not response["ok"] or response["status"] >= 400:
            continue
        if _looks_like_directory_index(response["body"]):
            exposed.append(
                {
                    "url": url,
                    "status": response["status"],
                    "body_snippet": response["body"][:500],
                }
            )
    if exposed:
        return Check(
            id="directory_listing",
            title="Directory indexing",
            status="warn",
            severity="medium",
            summary=f"Directory indexes were detected at {len(exposed)} path(s).",
            evidence={"exposed": exposed, "tested_paths": ["/", *common_paths]},
            recommendation="Disable automatic directory indexes at the web server.",
        )
    return Check(
        id="directory_listing",
        title="Directory indexing",
        status="pass",
        severity="info",
        summary="No directory index was detected at the root or common upload paths.",
        evidence={"tested_paths": ["/", *common_paths]},
        recommendation="Keep autoindex disabled and review static file exposure.",
    )


def check_exposed_files(target: Target) -> Check:
    started = time.monotonic()
    probes = [
        {
            "path": "/.git/HEAD",
            "test": lambda body: body.startswith("ref:") or "refs/heads/" in body[:300],
            "severity": "critical",
            "status": "fail",
            "label": "Git metadata is readable",
            "recommendation": "Block access to .git and rebuild from a clean deployment artifact.",
        },
        {
            "path": "/.git/config",
            "test": lambda body: "[core]" in body and (
                "repositoryformatversion" in body.lower() or "bare =" in body.lower()
            ),
            "severity": "critical",
            "status": "fail",
            "label": "Git configuration is readable",
            "recommendation": "Block access to .git and rotate any credentials in the repository config.",
        },
        {
            "path": "/.env",
            "test": lambda body: bool(re.search(r"(?m)^[A-Z][A-Z0-9_]{2,}=", body))
            and "<html" not in body.lower(),
            "severity": "high",
            "status": "fail",
            "label": "Environment file is readable",
            "recommendation": "Block dotfiles at the edge and rotate any exposed secrets.",
        },
        {
            "path": "/.aws/credentials",
            "test": lambda body: "aws_access_key_id" in body.lower()
            or "aws_secret_access_key" in body.lower(),
            "severity": "critical",
            "status": "fail",
            "label": "Cloud credential file is readable",
            "recommendation": "Block dotfiles and rotate the exposed cloud credentials.",
        },
        {
            "path": "/.DS_Store",
            "test": lambda body: "Bud1" in body,
            "severity": "low",
            "status": "warn",
            "label": "Finder metadata is readable",
            "recommendation": "Block .DS_Store files and remove them from deployment artifacts.",
        },
        {
            "path": "/backup.zip",
            "test": lambda body: body.startswith("PK\x03\x04"),
            "severity": "high",
            "status": "fail",
            "label": "Backup archive is downloadable",
            "recommendation": "Remove backups from the web root and store them in controlled storage.",
        },
        {
            "path": "/wp-config.php.bak",
            "test": lambda body: "db_password" in body.lower() or "db_name" in body.lower(),
            "severity": "critical",
            "status": "fail",
            "label": "Application configuration backup is readable",
            "recommendation": "Remove configuration backups and rotate exposed database credentials.",
        },
        {
            "path": "/WEB-INF/web.xml",
            "test": lambda body: "<web-app" in body.lower() or "<servlet" in body.lower(),
            "severity": "high",
            "status": "fail",
            "label": "Java web application descriptor is readable",
            "recommendation": "Block WEB-INF at the edge and review application routing.",
        },
        {
            "path": "/actuator/env",
            "test": lambda body: '"propertysources"' in body.lower()
            or ('"spring' in body.lower() and '"profiles"' in body.lower()),
            "severity": "high",
            "status": "fail",
            "label": "Spring Boot actuator environment is readable",
            "recommendation": "Restrict actuator endpoints and remove secret values from exposed environment data.",
        },
        {
            "path": "/server-status",
            "test": lambda body: "apache server status" in body.lower(),
            "severity": "medium",
            "status": "warn",
            "label": "Server status page is exposed",
            "recommendation": "Restrict server-status to trusted management networks.",
        },
        {
            "path": "/phpinfo.php",
            "test": lambda body: "phpinfo()" in body.lower()
            or ("php version" in body.lower() and "php credits" in body.lower()),
            "severity": "medium",
            "status": "warn",
            "label": "phpinfo() page is exposed",
            "recommendation": "Remove diagnostic endpoints from production.",
        },
    ]
    attempts: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    security_txt = False
    for probe in probes:
        url = target.base_url + probe["path"]
        response = request_once("GET", url, timeout=6.0, verify_tls=target.verify_tls)
        body = response["body"] or ""
        hit = bool(response["ok"] and response["status"] == 200 and probe["test"](body))
        attempts.append(
            {
                "path": probe["path"],
                "status": response["status"],
                "detected": hit,
                "error": response["error"],
            }
        )
        if hit:
            findings.append(
                {
                    "path": probe["path"],
                    "label": probe["label"],
                    "severity": probe["severity"],
                    "status": probe["status"],
                }
            )
    security_url = target.base_url + "/.well-known/security.txt"
    security_response = request_once("GET", security_url, timeout=6.0, verify_tls=target.verify_tls)
    if (
        security_response["ok"]
        and security_response["status"] == 200
        and "contact:" in (security_response["body"] or "").lower()
    ):
        security_txt = True
    attempts.append(
        {
            "path": "/.well-known/security.txt",
            "status": security_response["status"],
            "detected": security_txt,
            "error": security_response["error"],
        }
    )
    duration = int((time.monotonic() - started) * 1000)
    evidence = {
        "attempts": attempts,
        "findings": findings,
        "security_txt_published": security_txt,
        "scope": "short high-signal path list",
    }
    if findings:
        top = max(findings, key=lambda item: SEVERITY_ORDER.get(item["severity"], 0))
        return Check(
            id="exposed_files",
            title="Sensitive file exposure",
            status=top["status"],
            severity=top["severity"],
            summary="; ".join(item["label"] for item in findings) + ".",
            evidence=evidence,
            recommendation=top["recommendation"],
            duration_ms=duration,
        )
    summary = "No sensitive files were detected in the tested path set."
    if security_txt:
        summary += " A security.txt policy is published."
    return Check(
        id="exposed_files",
        title="Sensitive file exposure",
        status="pass",
        severity="info",
        summary=summary,
        evidence=evidence,
        recommendation="Keep deployment artifacts clean and block dotfiles at the edge.",
        duration_ms=duration,
    )


def _csp_directives(value: str) -> dict[str, list[str]]:
    directives: dict[str, list[str]] = {}
    for part in (value or "").split(";"):
        tokens = part.strip().split()
        if not tokens:
            continue
        directives[tokens[0].lower()] = tokens[1:]
    return directives

def _csp_effective(directives: dict[str, list[str]], name: str) -> list[str] | None:
    if name in directives:
        return directives[name]
    if name in {"script-src", "style-src", "img-src", "connect-src", "font-src", "media-src", "object-src"}:
        return directives.get("default-src")
    return None

# --------------------------------------------------------------------------
# Exposure
# --------------------------------------------------------------------------

def check_security_txt(target: Target) -> Check:
    started = time.monotonic()
    urls = [target.base_url + "/.well-known/security.txt", target.base_url + "/security.txt"]
    chosen = ""
    body = ""
    status_code: Any = None
    for url in urls:
        response = request_once("GET", url, timeout=6.0, verify_tls=target.verify_tls)
        if response["ok"] and response["status"] == 200 and "contact" in (response["body"] or "").lower():
            chosen, body, status_code = url, response["body"] or "", response["status"]
            break
        if status_code is None:
            status_code = response["status"]
    duration = int((time.monotonic() - started) * 1000)
    if not chosen:
        return Check(
            id="security_txt",
            title="security.txt policy",
            status="warn",
            severity="low",
            summary="No RFC 9116 security.txt policy was found.",
            evidence={"tested": urls, "status": status_code},
            recommendation="Publish /.well-known/security.txt with a Contact field and an Expires date.",
            duration_ms=duration,
        )
    fields: dict[str, list[str]] = {}
    for line in body.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or ":" not in line:
            continue
        name, _, value = line.partition(":")
        fields.setdefault(name.strip().lower(), []).append(value.strip())
    expires_raw = (fields.get("expires") or [""])[0]
    expired = False
    if expires_raw:
        try:
            expires_at = datetime.fromisoformat(expires_raw.replace("Z", "+00:00"))
            if expires_at.tzinfo is None:
                expires_at = expires_at.replace(tzinfo=timezone.utc)
            expired = expires_at < datetime.now(timezone.utc)
        except ValueError:
            expired = False
    has_contact = bool(fields.get("contact"))
    evidence = {
        "url": chosen,
        "fields": {name: values for name, values in fields.items() if name != "expires"},
        "expires": expires_raw,
        "expired": expired,
    }
    if not has_contact:
        return Check(
            id="security_txt",
            title="security.txt policy",
            status="warn",
            severity="low",
            summary="security.txt is published but has no Contact field.",
            evidence=evidence,
            recommendation="Add at least one Contact field so researchers can reach you.",
            duration_ms=duration,
        )
    if not expires_raw:
        return Check(
            id="security_txt",
            title="security.txt policy",
            status="warn",
            severity="low",
            summary="security.txt is published but has no Expires field.",
            evidence=evidence,
            recommendation="Add an Expires field so the policy is refreshed deliberately.",
            duration_ms=duration,
        )
    if expired:
        return Check(
            id="security_txt",
            title="security.txt policy",
            status="warn",
            severity="low",
            summary=f"security.txt is published but expired on {expires_raw}.",
            evidence=evidence,
            recommendation="Update the Expires date and re-review the policy.",
            duration_ms=duration,
        )
    return Check(
        id="security_txt",
        title="security.txt policy",
        status="pass",
        severity="info",
        summary="A current security.txt policy with Contact and Expires fields is published.",
        evidence=evidence,
        recommendation="Keep the policy current and review it each release cycle.",
        duration_ms=duration,
    )

def check_robots_txt(target: Target) -> Check:
    started = time.monotonic()
    url = target.base_url + "/robots.txt"
    response = request_once("GET", url, timeout=6.0, verify_tls=target.verify_tls)
    duration = int((time.monotonic() - started) * 1000)
    body = response["body"] or ""
    if not response["ok"] or response["status"] != 200 or "<html" in body[:200].lower():
        return Check(
            id="robots_txt",
            title="robots.txt & sitemap",
            status="info",
            severity="info",
            summary="No robots.txt file was returned.",
            evidence={"url": url, "status": response["status"], "error": response["error"]},
            recommendation="Publish robots.txt if crawler guidance is intended.",
            duration_ms=duration,
        )
    disallowed: list[str] = []
    allowed: list[str] = []
    sitemaps: list[str] = []
    for line in body.splitlines():
        line = line.split("#", 1)[0].strip()
        if ":" not in line:
            continue
        name, _, value = line.partition(":")
        name = name.strip().lower()
        value = value.strip()
        if not value:
            continue
        if name == "disallow":
            disallowed.append(value)
        elif name == "allow":
            allowed.append(value)
        elif name == "sitemap":
            sitemaps.append(value)
    evidence = {
        "url": url,
        "disallow": disallowed[:50],
        "allow": allowed[:50],
        "sitemaps": sitemaps[:20],
        "disallow_count": len(disallowed),
    }
    sensitive = [
        path
        for path in disallowed
        if re.match(r"^/(admin|backup|config|private|internal|api|db|sql|logs?|tmp)", path, re.IGNORECASE)
    ]
    if sensitive:
        return Check(
            id="robots_txt",
            title="robots.txt & sitemap",
            status="warn",
            severity="low",
            summary=(
                "robots.txt discloses "
                f"{len(sensitive)} sensitive-looking path(s): "
                + ", ".join(sensitive[:5])
                + "."
            ),
            evidence={**evidence, "sensitive_paths": sensitive[:20]},
            recommendation=(
                "robots.txt is public. Do not use it to hide sensitive paths — "
                "enforce access control on the paths themselves."
            ),
            duration_ms=duration,
        )
    if sitemaps:
        return Check(
            id="robots_txt",
            title="robots.txt & sitemap",
            status="info",
            severity="info",
            summary=f"robots.txt publishes {len(sitemaps)} sitemap reference(s).",
            evidence=evidence,
            recommendation="Keep sitemaps current and confirm they do not expose internal URLs.",
            duration_ms=duration,
        )
    return Check(
        id="robots_txt",
        title="robots.txt & sitemap",
        status="info",
        severity="info",
        summary="robots.txt is published without sitemap references.",
        evidence=evidence,
        recommendation="Add a Sitemap directive when you maintain a sitemap.",
        duration_ms=duration,
    )

def check_api_discovery(target: Target) -> Check:
    started = time.monotonic()
    probes = [
        ("/openapi.json", lambda b, c: '"openapi"' in b[:4000]),
        ("/swagger.json", lambda b, c: '"swagger"' in b[:4000]),
        ("/api-docs", lambda b, c: "swagger" in b[:4000].lower() or "openapi" in b[:4000].lower()),
        ("/swagger-ui.html", lambda b, c: "swagger" in b[:4000].lower()),
        ("/graphql", lambda b, c: ('"__typename"' in b or "graphql" in b[:2000].lower()) and "<!doctype html>" not in b[:200].lower()),
        ("/.well-known/openid-configuration", lambda b, c: '"issuer"' in b[:4000] and b.strip().startswith("{")),
        ("/.well-known/change-password", lambda b, c: c in (302, 303) and "<!doctype html>" not in b[:200].lower()),
    ]
    hits: list[dict[str, Any]] = []
    attempts: list[dict[str, Any]] = []
    for path, test in probes:
        timeout = _budget_timeout(6.0)
        if timeout is None:
            break
        url = target.base_url + path
        response = request_once("GET", url, timeout=timeout, verify_tls=target.verify_tls)
        body = response["body"] or ""
        hit = bool(response["ok"] and response["status"] == 200 and test(body, response["status"]))
        attempts.append({"path": path, "status": response["status"], "detected": hit})
        if hit:
            hits.append({"path": path, "status": response["status"], "bytes": len(body)})
    duration = int((time.monotonic() - started) * 1000)
    evidence = {"attempts": attempts, "hits": hits}
    if hits:
        return Check(
            id="api_discovery",
            title="API metadata discovery",
            status="warn",
            severity="low",
            summary=(
                "Public API metadata is reachable at "
                + ", ".join(hit["path"] for hit in hits)
                + "."
            ),
            evidence=evidence,
            recommendation=(
                "Confirm the schema is meant to be public. Restrict interactive documentation "
                "in production if the API is not an advertised product surface."
            ),
            duration_ms=duration,
        )
    return Check(
        id="api_discovery",
        title="API metadata discovery",
        status="pass",
        severity="info",
        summary="No public API schema or documentation endpoints were found.",
        evidence=evidence,
        recommendation="Keep schema endpoints private unless the API is intentionally public.",
        duration_ms=duration,
    )

# --------------------------------------------------------------------------
# Web policy depth
# --------------------------------------------------------------------------

def check_cookies_deep(target: Target, meta: dict[str, Any]) -> Check:
    raw_cookies = meta.get("set_cookie") or []
    if not raw_cookies:
        return Check(
            id="cookie_attributes_deep",
            title="Cookie scope and lifetime",
            status="info",
            severity="info",
            summary="No cookies were set by the landing page.",
            evidence={"cookies": []},
            recommendation="Re-check after authenticating to inspect session cookies.",
        )
    parsed: list[dict[str, Any]] = []
    problems: list[str] = []
    for raw in raw_cookies[:20]:
        parts = [part.strip() for part in str(raw).split(";")]
        name = parts[0].split("=", 1)[0].strip()
        attrs = {}
        for part in parts[1:]:
            key, _, value = part.partition("=")
            attrs[key.strip().lower()] = value.strip()
        flags = {key for key in attrs}
        domain = attrs.get("domain", "")
        path = attrs.get("path", "")
        max_age = attrs.get("max-age", "")
        same_site = attrs.get("samesite", "")
        prefixed = name.startswith("__Host-") or name.startswith("__Secure-")
        entry = {
            "name": name,
            "domain": domain,
            "path": path,
            "max_age": max_age,
            "same_site": same_site,
            "secure": "secure" in flags,
            "http_only": "httponly" in flags,
            "prefixed": prefixed,
        }
        parsed.append(entry)
        if same_site.lower() not in {"lax", "strict", "none"}:
            problems.append(f"{name} has no SameSite attribute")
        elif same_site.lower() == "none" and "secure" not in flags:
            problems.append(f"{name} uses SameSite=None without Secure")
        if not domain and _session_cookie(name) and "secure" not in flags:
            problems.append(f"{name} is a session cookie without Secure")
        if name.startswith("__Host-") and (domain or path not in {"", "/"} or "secure" not in flags):
            problems.append(f"{name} violates the __Host- prefix contract")
        if name.startswith("__Secure-") and "secure" not in flags:
            problems.append(f"{name} violates the __Secure- prefix contract")
    evidence = {"cookies": parsed, "problems": problems}
    if problems:
        return Check(
            id="cookie_attributes_deep",
            title="Cookie scope and lifetime",
            status="warn",
            severity="medium",
            summary=f"{len(problems)} cookie scope or prefix issue(s) detected.",
            evidence=evidence,
            recommendation="Tighten cookie scope: explicit Path, no parent-domain wildcards, and correct prefixes.",
        )
    return Check(
        id="cookie_attributes_deep",
        title="Cookie scope and lifetime",
        status="pass",
        severity="info",
        summary=f"Cookie scope looks correct across {len(parsed)} cookie(s).",
        evidence=evidence,
        recommendation="Keep cookie prefixes and scopes aligned with the authentication design.",
    )

def check_cors_deep(target: Target, path: str) -> Check:
    started = time.monotonic()
    url = target.base_url + path
    results: dict[str, Any] = {}
    findings: list[str] = []

    null_response = request_once(
        "GET", url, headers={"Origin": "null"}, timeout=6.0, verify_tls=target.verify_tls
    )
    if null_response["ok"]:
        acao = _get_header(null_response["headers"], "Access-Control-Allow-Origin")
        results["null_origin"] = acao
        if acao == "null":
            findings.append("the target trusts the null origin")
    preflight = request_once(
        "OPTIONS",
        url,
        headers={
            "Origin": "https://scanner.vulncult.invalid",
            "Access-Control-Request-Method": "DELETE",
            "Access-Control-Request-Headers": "authorization",
        },
        timeout=6.0,
        verify_tls=target.verify_tls,
    )
    if preflight["ok"]:
        results["preflight"] = {
            "status": preflight["status"],
            "allow_origin": _get_header(preflight["headers"], "Access-Control-Allow-Origin"),
            "allow_methods": _get_header(preflight["headers"], "Access-Control-Allow-Methods"),
            "allow_headers": _get_header(preflight["headers"], "Access-Control-Allow-Headers"),
            "allow_credentials": _get_header(
                preflight["headers"], "Access-Control-Allow-Credentials"
            ),
        }
        if results["preflight"]["allow_origin"] == "*" and results["preflight"][
            "allow_credentials"
        ].lower() == "true":
            findings.append("preflight combines a wildcard origin with credentials")
        allowed_methods = (results["preflight"]["allow_methods"] or "").upper()
        if "*" in allowed_methods:
            findings.append("preflight allows any method")
    duration = int((time.monotonic() - started) * 1000)
    evidence = {"url": url, "results": results}
    if findings:
        return Check(
            id="cors_deep",
            title="CORS edge cases",
            status="fail",
            severity="high",
            summary="CORS edge-case review found: " + "; ".join(findings) + ".",
            evidence=evidence,
            recommendation="Reject the null origin, use an explicit method allowlist, and never pair wildcards with credentials.",
            duration_ms=duration,
        )
    return Check(
        id="cors_deep",
        title="CORS edge cases",
        status="pass",
        severity="info",
        summary="Null-origin and preflight probes returned no permissive CORS policy.",
        evidence=evidence,
        recommendation="Keep the allowlist explicit and re-test after origin changes.",
        duration_ms=duration,
    )

def check_http_methods_deep(target: Target, path: str) -> Check:
    started = time.monotonic()
    url = target.base_url + path
    probed = ("GET", "HEAD", "OPTIONS", "TRACE", "PUT", "DELETE", "PATCH", "CONNECT")
    observed: dict[str, Any] = {}
    risky: list[str] = []
    for method in probed:
        timeout = _budget_timeout(5.0)
        if timeout is None:
            break
        response = request_once(method, url, timeout=timeout, verify_tls=target.verify_tls)
        observed[method] = {"status": response["status"], "error": response["error"]}
        if method == "TRACE" and response["ok"] and response["status"] < 400:
            risky.append("TRACE is accepted")
        if method in {"PUT", "DELETE", "PATCH"} and response["ok"] and response["status"] < 300:
            risky.append(f"{method} returned {response['status']} on the landing page")
    duration = int((time.monotonic() - started) * 1000)
    allow = _get_header(
        (request_once("OPTIONS", url, timeout=5.0, verify_tls=target.verify_tls)["headers"]), "Allow"
    )
    evidence = {"url": url, "probed": observed, "allow": allow}
    if risky:
        return Check(
            id="http_methods_deep",
            title="HTTP method surface (deep)",
            status="warn",
            severity="medium",
            summary="Risky method behavior: " + "; ".join(risky) + ".",
            evidence=evidence,
            recommendation="Disable TRACE and reject state-changing methods on static or public paths.",
            duration_ms=duration,
        )
    return Check(
        id="http_methods_deep",
        title="HTTP method surface (deep)",
        status="pass",
        severity="info",
        summary="No risky HTTP method behavior was observed across " + str(len(observed)) + " methods.",
        evidence=evidence,
        recommendation="Keep unused methods rejected at the edge.",
        duration_ms=duration,
    )

def check_csp_deep(target: Target, meta: dict[str, Any]) -> Check:
    value = _get_header(meta.get("headers") or {}, "Content-Security-Policy")
    if not value:
        return Check(
            id="csp_deep",
            title="Content Security Policy depth",
            status="warn",
            severity="medium",
            summary="No Content-Security-Policy header is present to analyze.",
            evidence={"value": ""},
            recommendation="Define a CSP with default-src 'self' and no unsafe-inline or unsafe-eval.",
        )
    directives = _csp_directives(value)
    problems: list[str] = []
    notes: list[str] = []
    if "default-src" not in directives:
        problems.append("default-src is not declared")
    script = _csp_effective(directives, "script-src") or []
    lowered_script = [token.lower() for token in script]
    if "'unsafe-inline'" in lowered_script:
        problems.append("script-src allows 'unsafe-inline'")
    if "'unsafe-eval'" in lowered_script:
        problems.append("script-src allows 'unsafe-eval'")
    if "*" in script:
        problems.append("script-src allows any host (*)")
    if "data:" in lowered_script:
        problems.append("script-src allows data: URIs")
    object_src = _csp_effective(directives, "object-src") or []
    if not object_src:
        problems.append("object-src is not restricted")
    elif "'none'" not in [token.lower() for token in object_src]:
        notes.append("object-src is not 'none'")
    if "frame-ancestors" not in directives:
        problems.append("frame-ancestors is not declared")
    if "base-uri" not in directives:
        problems.append("base-uri is not declared")
    if "upgrade-insecure-requests" not in directives and target.scheme == "https":
        notes.append("upgrade-insecure-requests is not declared")
    evidence = {
        "value": value[:2000],
        "directives": {name: tokens[:12] for name, tokens in directives.items()},
        "problems": problems,
        "notes": notes,
    }
    if problems:
        return Check(
            id="csp_deep",
            title="Content Security Policy depth",
            status="warn",
            severity="medium",
            summary=f"{len(problems)} CSP weakness(es): " + "; ".join(problems[:4]) + ".",
            evidence=evidence,
            recommendation="Remove unsafe sources, declare object-src 'none', and set frame-ancestors and base-uri.",
        )
    if notes:
        return Check(
            id="csp_deep",
            title="Content Security Policy depth",
            status="pass",
            severity="info",
            summary="CSP is well-formed with minor hardening opportunities.",
            evidence=evidence,
            recommendation="Consider adding upgrade-insecure-requests and tightening object-src.",
        )
    return Check(
        id="csp_deep",
        title="Content Security Policy depth",
        status="pass",
        severity="info",
        summary="CSP directives are restrictive and complete.",
        evidence=evidence,
        recommendation="Re-review the policy whenever third-party scripts are added.",
    )

def check_clickjacking(target: Target, meta: dict[str, Any]) -> Check:
    headers = meta.get("headers") or {}
    xfo = _get_header(headers, "X-Frame-Options")
    csp = _get_header(meta.get("headers") or {}, "Content-Security-Policy")
    ancestors: list[str] | None = None
    if csp:
        ancestors = _csp_directives(csp).get("frame-ancestors")
    evidence = {"xfo": xfo, "frame_ancestors": ancestors or []}
    xfo_ok = xfo.strip().upper() in {"DENY", "SAMEORIGIN"}
    csp_ok = bool(ancestors) and "*" not in ancestors
    if xfo_ok and csp_ok:
        return Check(
            id="clickjacking",
            title="Clickjacking protection",
            status="pass",
            severity="info",
            summary="Framing is restricted by both X-Frame-Options and CSP frame-ancestors.",
            evidence=evidence,
            recommendation="Keep both controls aligned as the application evolves.",
        )
    if xfo_ok or csp_ok:
        return Check(
            id="clickjacking",
            title="Clickjacking protection",
            status="pass",
            severity="info",
            summary="Framing is restricted by one of X-Frame-Options or CSP frame-ancestors.",
            evidence=evidence,
            recommendation="Add the missing control so legacy and modern browsers are both covered.",
        )
    if xfo or ancestors:
        return Check(
            id="clickjacking",
            title="Clickjacking protection",
            status="warn",
            severity="medium",
            summary="Framing protection is present but not restrictive.",
            evidence=evidence,
            recommendation="Use X-Frame-Options DENY or SAMEORIGIN and frame-ancestors 'self'.",
        )
    return Check(
        id="clickjacking",
        title="Clickjacking protection",
        status="fail",
        severity="medium",
        summary="No X-Frame-Options or CSP frame-ancestors directive was returned.",
        evidence=evidence,
        recommendation="Add X-Frame-Options DENY or SAMEORIGIN and a CSP frame-ancestors directive.",
    )

def check_mixed_content(target: Target, meta: dict[str, Any]) -> Check:
    if target.scheme != "https":
        return Check(
            id="mixed_content",
            title="Mixed content",
            status="info",
            severity="info",
            summary="Mixed content only applies to HTTPS pages.",
            evidence={"scheme": target.scheme},
            recommendation="Serve the page over HTTPS before evaluating mixed content.",
        )
    body = meta.get("body_head") or ""
    pattern = re.compile(
        r"""(?:src|href)\s*=\s*["'](http://[^"'>\s]+)""",
        re.IGNORECASE,
    )
    insecure = sorted(set(pattern.findall(body)))
    evidence = {"insecure_references": insecure[:25], "count": len(insecure)}
    if insecure:
        return Check(
            id="mixed_content",
            title="Mixed content",
            status="warn",
            severity="medium",
            summary=f"{len(insecure)} HTTP subresource reference(s) found on an HTTPS page.",
            evidence=evidence,
            recommendation="Serve every subresource over HTTPS or use scheme-relative URLs.",
        )
    return Check(
        id="mixed_content",
        title="Mixed content",
        status="pass",
        severity="info",
        summary="No insecure HTTP subresource references were found in the page markup.",
        evidence=evidence,
        recommendation="Keep CSP upgrade-insecure-requests enabled as a safety net.",
    )

def check_subresource_integrity(target: Target, meta: dict[str, Any]) -> Check:
    body = meta.get("body_head") or ""
    tag_pattern = re.compile(r"<(script|link)\b[^>]*>", re.IGNORECASE)
    external = 0
    with_integrity = 0
    samples: list[dict[str, str]] = []
    for match in tag_pattern.finditer(body):
        tag = match.group(0)
        lowered = tag.lower()
        if match.group(1).lower() == "link" and "stylesheet" not in lowered:
            continue
        url_match = re.search(r'(?:src|href)\s*=\s*["\']([^"\']+)["\']', tag, re.IGNORECASE)
        if not url_match:
            continue
        url = url_match.group(1)
        if url.startswith("/") or url.startswith("./") or url.startswith("#"):
            continue
        external += 1
        has_integrity = "integrity=" in lowered
        if has_integrity:
            with_integrity += 1
        if len(samples) < 12:
            samples.append({"url": url[:200], "integrity": str(has_integrity).lower()})
    evidence = {
        "external_resources": external,
        "with_integrity": with_integrity,
        "samples": samples,
    }
    if external == 0:
        return Check(
            id="subresource_integrity",
            title="Subresource integrity",
            status="info",
            severity="info",
            summary="No externally hosted scripts or stylesheets were found in the page markup.",
            evidence=evidence,
            recommendation="Add integrity attributes if third-party assets are introduced.",
        )
    missing = external - with_integrity
    if missing:
        return Check(
            id="subresource_integrity",
            title="Subresource integrity",
            status="warn",
            severity="medium",
            summary=f"{missing} of {external} externally hosted asset(s) lack an integrity attribute.",
            evidence=evidence,
            recommendation="Add SRI hashes and crossorigin attributes to third-party scripts and stylesheets.",
        )
    return Check(
        id="subresource_integrity",
        title="Subresource integrity",
        status="pass",
        severity="info",
        summary=f"All {external} externally hosted asset(s) use subresource integrity.",
        evidence=evidence,
        recommendation="Regenerate hashes whenever a pinned asset version changes.",
    )

def check_info_leak(target: Target, meta: dict[str, Any]) -> Check:
    body = meta.get("body_head") or ""
    markers: dict[str, str] = {}
    rules = [
        ("stack trace", re.compile(r"(Traceback \(most recent call last\)|at [\w.$]+\([\w.]+\.java:\d+\))")),
        ("sql error", re.compile(r"(SQL syntax.*MySQL|ORA-\d{5}|PostgreSQL.*ERROR|sqlite3\.OperationalError)", re.IGNORECASE)),
        ("debug output", re.compile(r"(Whoops!|Django\s+DEBUG\s*=|DEBUG\s*=\s*True|Xdebug)", re.IGNORECASE)),
        ("internal path", re.compile(r"(/var/www/|C:\\\\inetpub\\\\|/home/\w+/public_html)")),
        ("source map", re.compile(r"sourceMappingURL=[^\s\"']+\.map")),
        ("private key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
        ("cloud key", re.compile(r"(AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{35})")),
    ]
    for label, pattern in rules:
        match = pattern.search(body)
        if match:
            markers[label] = match.group(0)[:120]
    evidence = {"markers": markers, "body_bytes": len(body)}
    if markers:
        severity = "high" if {"private key", "cloud key"} & set(markers) else "medium"
        return Check(
            id="info_leak",
            title="Information leakage",
            status="fail" if severity == "high" else "warn",
            severity=severity,
            summary="The landing page discloses: " + ", ".join(markers) + ".",
            evidence=evidence,
            recommendation="Disable debug output, remove source maps from production, and rotate any exposed secret.",
        )
    return Check(
        id="info_leak",
        title="Information leakage",
        status="pass",
        severity="info",
        summary="No debug output, stack traces, or credential markers were found in the landing page.",
        evidence=evidence,
        recommendation="Keep debug output and source maps out of production builds.",
    )

def check_tech_fingerprint(target: Target, meta: dict[str, Any]) -> Check:
    headers = meta.get("headers") or {}
    body = (meta.get("body_head") or "").lower()
    signals: dict[str, str] = {}
    header_rules = {
        "X-Powered-By": "framework",
        "X-Generator": "cms",
        "X-AspNet-Version": "aspnet",
        "X-Drupal-Cache": "drupal",
        "X-Varnish": "varnish",
    }
    for header, label in header_rules.items():
        value = _get_header(headers, header)
        if value:
            signals[f"{label}:{header}"] = value[:120]
    body_rules = {
        "wp-content": "wordpress",
        "wp-includes": "wordpress",
        "drupal-settings-json": "drupal",
        "cdn.shopify.com": "shopify",
        "__next_data__": "nextjs",
        "data-reactroot": "react",
        "ng-version": "angular",
        "vue.js": "vue",
        "jquery": "jquery",
    }
    for marker, label in body_rules.items():
        if marker in body:
            signals.setdefault(f"body:{label}", marker)
    evidence = {"signals": signals, "count": len(signals)}
    if signals:
        return Check(
            id="tech_fingerprint",
            title="Technology fingerprint",
            status="info",
            severity="info",
            summary="Passive fingerprint signals: " + ", ".join(sorted(signals)) + ".",
            evidence=evidence,
            recommendation="Remove unnecessary version headers and keep detected components patched.",
        )
    return Check(
        id="tech_fingerprint",
        title="Technology fingerprint",
        status="pass",
        severity="info",
        summary="No strong technology fingerprint signals were found.",
        evidence=evidence,
        recommendation="Keep version banners suppressed.",
    )

def check_cache_control(target: Target, meta: dict[str, Any]) -> Check:
    headers = meta.get("headers") or {}
    cache_control = _get_header(headers, "Cache-Control")
    pragma = _get_header(headers, "Pragma")
    expires = _get_header(headers, "Expires")
    lowered = cache_control.lower()
    no_store = "no-store" in lowered
    private = "private" in lowered
    evidence = {"cache_control": cache_control, "pragma": pragma, "expires": expires}
    if no_store:
        return Check(
            id="cache_control",
            title="Cache control",
            status="pass",
            severity="info",
            summary="The landing page is marked no-store.",
            evidence=evidence,
            recommendation="Keep no-store on authenticated and sensitive responses.",
        )
    if private:
        return Check(
            id="cache_control",
            title="Cache control",
            status="pass",
            severity="info",
            summary="The landing page is marked private.",
            evidence=evidence,
            recommendation="Confirm shared caches cannot store authenticated responses.",
        )
    if not cache_control and not pragma and not expires:
        return Check(
            id="cache_control",
            title="Cache control",
            status="info",
            severity="info",
            summary="No cache directives were returned; browser heuristics apply.",
            evidence=evidence,
            recommendation="Set an explicit Cache-Control policy instead of relying on heuristics.",
        )
    return Check(
        id="cache_control",
        title="Cache control",
        status="info",
        severity="info",
        summary="A public or time-based cache policy is in effect.",
        evidence=evidence,
        recommendation="Verify authenticated responses are not covered by the same public policy.",
    )

def check_redirect_chain(target: Target, path: str) -> Check:
    started = time.monotonic()
    url = target.base_url + path
    chain: list[dict[str, Any]] = []
    visited: set[str] = set()
    current = url
    final_status: Any = None
    loop = False
    downgrade = False
    external = ""
    for _ in range(8):
        if current in visited:
            loop = True
            break
        visited.add(current)
        timeout = _budget_timeout(6.0)
        if timeout is None:
            break
        response = request_once("GET", current, timeout=timeout, verify_tls=target.verify_tls)
        final_status = response["status"]
        chain.append(
            {
                "url": current,
                "status": response["status"],
                "location": _get_header(response["headers"], "Location"),
            }
        )
        if not response["ok"] or response["status"] not in {301, 302, 303, 307, 308}:
            break
        location = _get_header(response["headers"], "Location")
        if not location:
            break
        nxt = urljoin(current, location)
        parsed = urlsplit(nxt)
        if urlsplit(current).scheme == "https" and parsed.scheme == "http":
            downgrade = True
        if parsed.hostname and target.host and parsed.hostname.lower() != target.host.lower():
            external = nxt
        current = nxt
    duration = int((time.monotonic() - started) * 1000)
    evidence = {"chain": chain, "loop": loop, "downgrade": downgrade, "external": external}
    if loop:
        return Check(
            id="redirect_chain",
            title="Redirect chain",
            status="warn",
            severity="medium",
            summary="The redirect chain loops.",
            evidence=evidence,
            recommendation="Break the redirect loop and keep a single canonical hop.",
            duration_ms=duration,
        )
    if downgrade:
        return Check(
            id="redirect_chain",
            title="Redirect chain",
            status="fail",
            severity="high",
            summary="The redirect chain downgrades from HTTPS to HTTP.",
            evidence=evidence,
            recommendation="Never redirect an HTTPS request to a plain HTTP URL.",
            duration_ms=duration,
        )
    if len(chain) > 2:
        return Check(
            id="redirect_chain",
            title="Redirect chain",
            status="warn",
            severity="low",
            summary=f"The landing page takes {len(chain) - 1} redirect(s) to resolve.",
            evidence=evidence,
            recommendation="Collapse the chain to a single canonical redirect.",
            duration_ms=duration,
        )
    return Check(
        id="redirect_chain",
        title="Redirect chain",
        status="pass",
        severity="info",
        summary=(
            f"The landing page resolves in {len(chain) - 1} redirect(s)."
            if len(chain) > 1
            else "The landing page responds without redirects."
        ),
        evidence=evidence,
        recommendation="Keep redirects canonical and same-origin.",
        duration_ms=duration,
    )

def check_hsts_preload(target: Target, meta: dict[str, Any]) -> Check:
    value = _get_header(meta.get("headers") or {}, "Strict-Transport-Security")
    if target.scheme != "https":
        return Check(
            id="hsts_preload",
            title="HSTS preload eligibility",
            status="info",
            severity="info",
            summary="HSTS preload only applies to HTTPS origins.",
            evidence={"scheme": target.scheme},
            recommendation="Serve the target over HTTPS first.",
        )
    if not value:
        return Check(
            id="hsts_preload",
            title="HSTS preload eligibility",
            status="warn",
            severity="low",
            summary="No HSTS header is present, so preload eligibility cannot be met.",
            evidence={"value": ""},
            recommendation="Enable HSTS with max-age=63072000; includeSubDomains; preload.",
        )
    lowered = value.lower()
    match = re.search(r"max-age=(\d+)", lowered)
    age = int(match.group(1)) if match else 0
    checks = {
        "max_age_ge_1y": age >= 31536000,
        "include_subdomains": "includesubdomains" in lowered,
        "preload_directive": "preload" in lowered,
    }
    evidence = {"value": value, "max_age": age, "criteria": checks}
    if all(checks.values()):
        return Check(
            id="hsts_preload",
            title="HSTS preload eligibility",
            status="pass",
            severity="info",
            summary="The HSTS policy meets the browser preload requirements.",
            evidence=evidence,
            recommendation="Submit the domain to hstspreload.org once every subdomain is HTTPS-only.",
        )
    missing = [name for name, ok in checks.items() if not ok]
    return Check(
        id="hsts_preload",
        title="HSTS preload eligibility",
        status="warn",
        severity="low",
        summary="The HSTS policy does not yet meet preload requirements: " + ", ".join(missing) + ".",
        evidence=evidence,
        recommendation="Set max-age=63072000; includeSubDomains; preload only after every subdomain is HTTPS-only.",
    )

def check_js_dependencies(target: Target, meta: dict[str, Any]) -> Check:
    body = meta.get("body_head") or ""
    pattern = re.compile(r'<script\b[^>]*src\s*=\s*["\']([^"\']+)["\']', re.IGNORECASE)
    urls = sorted(set(pattern.findall(body)))
    libraries: dict[str, str] = {}
    rules = {
        "jquery": re.compile(r"jquery[.-]?(\d+\.\d+(?:\.\d+)?)", re.IGNORECASE),
        "bootstrap": re.compile(r"bootstrap[.-]?(\d+\.\d+(?:\.\d+)?)", re.IGNORECASE),
        "react": re.compile(r"react[.-]?(\d+\.\d+(?:\.\d+)?)", re.IGNORECASE),
        "vue": re.compile(r"vue[.-]?(\d+\.\d+(?:\.\d+)?)", re.IGNORECASE),
        "angular": re.compile(r"angular[.-]?(\d+\.\d+(?:\.\d+)?)", re.IGNORECASE),
        "lodash": re.compile(r"lodash[.-]?(\d+\.\d+(?:\.\d+)?)", re.IGNORECASE),
        "moment": re.compile(r"moment[.-]?(\d+\.\d+(?:\.\d+)?)", re.IGNORECASE),
    }
    for url in urls:
        for name, rule in rules.items():
            match = rule.search(url)
            if match:
                libraries.setdefault(name, match.group(1))
    evidence = {"scripts": urls[:40], "script_count": len(urls), "libraries": libraries}
    if libraries:
        return Check(
            id="js_dependencies",
            title="JavaScript dependency inventory",
            status="info",
            severity="info",
            summary=(
                f"{len(urls)} script(s) loaded; identified "
                + ", ".join(f"{name} {version}" for name, version in libraries.items())
                + "."
            ),
            evidence=evidence,
            recommendation="Verify identified library versions against the current release and remove unused scripts.",
        )
    return Check(
        id="js_dependencies",
        title="JavaScript dependency inventory",
        status="info",
        severity="info",
        summary=f"{len(urls)} client script(s) loaded; no versioned library filenames were identified.",
        evidence=evidence,
        recommendation="Pin and review client-side dependencies as part of the release process.",
    )

def check_cdn_waf(target: Target, meta: dict[str, Any]) -> Check:
    headers = meta.get("headers") or {}
    providers: dict[str, str] = {}
    rules = {
        "Cloudflare": ("cf-ray", "server"),
        "Akamai": ("x-akamai-transformed", "akamai-grn"),
        "Fastly": ("x-served-by", "x-fastly-request-id"),
        "AWS CloudFront": ("x-amz-cf-id", "x-amz-cf-pop"),
        "Azure Front Door": ("x-azure-ref", "x-fd-int-roxy-purgeid"),
        "Sucuri": ("x-sucuri-id", "x-sucuri-cache"),
        "Imperva": ("x-iwaf", "x-cdn"),
        "Varnish": ("x-varnish", "via"),
    }
    for provider, names in rules.items():
        for name in names:
            value = _get_header(headers, name)
            if value and (provider != "Cloudflare" or name != "server" or "cloudflare" in value.lower()):
                providers[provider] = f"{name}: {value[:100]}"
                break
    waf_markers = {
        name: _get_header(headers, name)
        for name in ("x-sucuri-id", "x-akamai-transformed", "x-iwaf", "cf-mitigated")
    }
    waf_markers = {name: value for name, value in waf_markers.items() if value}
    evidence = {"providers": providers, "waf_markers": waf_markers}
    if providers or waf_markers:
        return Check(
            id="cdn_waf",
            title="CDN & WAF hints",
            status="info",
            severity="info",
            summary="Edge infrastructure identified: " + ", ".join(sorted(providers) or ["WAF header only"]) + ".",
            evidence=evidence,
            recommendation="Confirm the edge is expected, terminates TLS correctly, and forwards client IPs safely.",
        )
    return Check(
        id="cdn_waf",
        title="CDN & WAF hints",
        status="info",
        severity="info",
        summary="No CDN or WAF provider was identified from response headers.",
        evidence=evidence,
        recommendation="Document whether an edge proxy fronts this origin.",
    )

def check_email_authentication(target: Target) -> Check:
    host = (target.host or "").strip().lower()
    try:
        ipaddress.ip_address(host)
        return Check(
            id="email_authentication",
            title="Email authentication records",
            status="info",
            severity="info",
            summary="Email authentication applies to a domain, not an IP address target.",
            evidence={"host": host},
            recommendation="Run this module against the domain name that sends mail.",
        )
    except ValueError:
        pass
    try:
        import dns.resolver  # type: ignore
        import dns.exception  # type: ignore
    except ImportError:
        return Check(
            id="email_authentication",
            title="Email authentication records",
            status="unknown",
            severity="info",
            summary="dnspython is not installed, so DNS email records could not be queried.",
            evidence={"host": host},
            recommendation="Install dnspython to enable SPF, DKIM, and DMARC checks.",
        )
    started = time.monotonic()

    def lookup(name: str) -> list[str]:
        try:
            answers = dns.resolver.resolve(name, "TXT", lifetime=5.0)
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.NoNameservers, dns.exception.Timeout, Exception):
            return []
        records = []
        for answer in answers:
            text = b"".join(getattr(answer, "strings", []) or [])
            records.append(text.decode("utf-8", "replace") if text else str(answer))
        return records

    def mx(name: str) -> list[str]:
        try:
            return [str(r.exchange).rstrip(".") for r in dns.resolver.resolve(name, "MX", lifetime=5.0)]
        except Exception:
            return []

    labels = host.split(".")
    # Organisational domain: the last two labels, or three for second-level ccTLDs (com.gh, co.uk).
    org = ".".join(labels[-3:]) if len(labels) >= 3 and labels[-2] in {"com", "co", "org", "net", "gov", "edu", "ac"} and len(labels[-1]) == 2 else ".".join(labels[-2:])
    is_subdomain = host != org

    root_records = lookup(host)
    spf = [record for record in root_records if record.lower().startswith("v=spf1")]
    mail_hosts = mx(host)
    dmarc = [r for r in lookup(f"_dmarc.{host}") if "v=dmarc1" in r.lower()]
    dmarc_source = host if dmarc else ""
    if not dmarc and is_subdomain:
        dmarc = [r for r in lookup(f"_dmarc.{org}") if "v=dmarc1" in r.lower()]
        dmarc_source = org if dmarc else ""
    dkim_selectors = ("default", "google", "selector1", "selector2", "k1", "s1", "mail", "dkim")
    dkim_found = [
        sel for sel in dkim_selectors
        if any("v=dkim1" in r.lower() or "p=" in r.lower() for r in lookup(f"{sel}._domainkey.{host}"))
    ]
    duration = int((time.monotonic() - started) * 1000)
    spf_all = ""
    if spf:
        match = re.search(r"([~\-+?]all)\b", spf[0], re.IGNORECASE)
        spf_all = match.group(1) if match else ""
    dmarc_policy = ""
    if dmarc:
        # A subdomain inherits sp= (or p=) from the organisational record.
        key = "sp" if dmarc_source == org and is_subdomain and re.search(r"\bsp\s*=", dmarc[0]) else "p"
        match = re.search(rf"\b{key}\s*=\s*(none|quarantine|reject)", dmarc[0], re.IGNORECASE)
        dmarc_policy = match.group(1).lower() if match else ""
    sends_mail = bool(mail_hosts or spf)
    evidence = {
        "host": host,
        "organisational_domain": org,
        "mx": mail_hosts,
        "spf": spf,
        "dmarc": dmarc,
        "dmarc_found_at": dmarc_source,
        "dmarc_policy": dmarc_policy,
        "dkim_selectors_found": dkim_found,
        "dkim_selectors_tested": list(dkim_selectors),
    }
    problems: list[str] = []
    if sends_mail and not spf:
        problems.append("no SPF record")
    elif spf_all.lower() in {"+all", "?all"}:
        problems.append(f"SPF ends with {spf_all}, which lets anyone send as this domain")
    if not dmarc:
        problems.append(f"no DMARC record on {host}" + (f" or {org}" if is_subdomain else ""))
    elif dmarc_policy == "none":
        where = f" (inherited from {org})" if dmarc_source == org and is_subdomain else ""
        problems.append(f"DMARC is p=none{where}, so spoofed mail is reported but still delivered")
    if not sends_mail and dmarc and dmarc_policy in {"quarantine", "reject"}:
        problems = []
    if problems:
        severity = "high" if (sends_mail and not spf and not dmarc) else "medium"
        note = "" if sends_mail else f" {host} does not receive mail, but anyone can still send mail claiming to be it."
        return Check(
            id="email_authentication",
            title="Email spoofing protection",
            status="warn",
            severity=severity,
            summary="Email authentication gaps: " + "; ".join(problems) + "." + note,
            evidence=evidence,
            recommendation=(
                "Publish SPF ending in -all or ~all, and a DMARC record moving to p=quarantine then p=reject "
                "once reports show legitimate mail passes."
                + ("" if sends_mail else " For domains that never send mail: v=spf1 -all and p=reject.")
            ),
            duration_ms=duration,
        )
    return Check(
        id="email_authentication",
        title="Email spoofing protection",
        status="pass",
        severity="info",
        summary=(
            f"SPF and DMARC ({dmarc_policy}) protect this domain"
            + (f"; DKIM found for {', '.join(dkim_found)}." if dkim_found else "; DKIM selectors can't be listed from outside, so DKIM was not judged.")
        ),
        evidence=evidence,
        recommendation="Keep records current and read DMARC aggregate reports.",
        duration_ms=duration,
    )


def lab_proof(target: Target, session_paths: list[str]) -> Check:
    if not target.is_loopback:
        return Check(
            id="lab_chain_a",
            title="Controlled lab proof (session injection + LFI)",
            status="info",
            severity="info",
            summary="Skipped: the controlled proof only runs against loopback lab targets.",
            evidence={"reason": "non-loopback target"},
            recommendation="Use the bundled lab or an isolated loopback environment.",
        )
    started = time.monotonic()
    canary = "VV_CANARY_" + secrets.token_hex(8)
    sid = "vvlab" + secrets.token_hex(10)
    php_code = f'<?php echo "{canary}"; ?>'
    escaped = php_code.replace('"', '\\"')
    boundary = "vvlab" + secrets.token_hex(8)
    body = multipart_body(
        fields=[("PHP_SESSION_UPLOAD_PROGRESS", "x"), ("PHPSESSID", sid)],
        files=[("f", escaped, b"Z", "application/octet-stream")],
        boundary=boundary,
    )
    plant_url = target.base_url + "/index.php"
    plant = request_once(
        "POST",
        plant_url,
        headers={
            "Content-Type": f"multipart/form-data; boundary={boundary}",
            "Cookie": f"PHPSESSID={sid}",
        },
        data=body,
        timeout=10.0,
        verify_tls=target.verify_tls,
    )
    attempts: list[dict[str, Any]] = []
    found_path = None
    for session_path in session_paths:
        session_file = f"{session_path.rstrip('/')}/sess_{sid}"
        lfi_url = target.base_url + "/vuln.php?page=" + quote(session_file, safe="")
        lfi = request_once(
            "GET",
            lfi_url,
            headers={"Cookie": f"PHPSESSID={sid}"},
            timeout=8.0,
            verify_tls=target.verify_tls,
        )
        hit = canary in (lfi["body"] or "")
        attempts.append(
            {
                "session_file": session_file,
                "status": lfi["status"],
                "canary_found": hit,
                "error": lfi["error"],
                "body_snippet": (lfi["body"] or "")[:300],
            }
        )
        if hit:
            found_path = session_file
            break
    duration = int((time.monotonic() - started) * 1000)
    evidence = {
        "plant_url": plant_url,
        "plant_status": plant["status"],
        "session_paths_tried": session_paths,
        "attempts": attempts,
        "canary": canary,
        "note": (
            "This proves raw filename storage in the session file plus an LFI sink. "
            "It is not a proof of the configured PHP advisory set."
        ),
    }
    if found_path:
        return Check(
            id="lab_chain_a",
            title="Controlled lab proof (session injection + LFI)",
            status="confirmed",
            severity="critical",
            summary=(
                "The lab canary executed through a poisoned session file and the lab LFI sink. "
                "This confirms the session-filename injection primitive in this environment."
            ),
            evidence={**evidence, "confirmed_session_file": found_path},
            recommendation=(
                "Remove LFI sinks and do not rely on the PHP patch to fix this chain. "
                "This is a demonstration primitive, not a core-CVE confirmation."
            ),
            duration_ms=duration,
        )
    return Check(
        id="lab_chain_a",
        title="Controlled lab proof (session injection + LFI)",
        status="fail",
        severity="info",
        summary="The lab canary was not observed. Check that the lab is running with cleanup disabled.",
        evidence=evidence,
        recommendation="Start the bundled lab and confirm session.save_path and session.upload_progress.cleanup=Off.",
        duration_ms=duration,
    )


def check_port_scan(target: Target) -> Check:
    host = target.host
    top_ports = [
        21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 465, 587,
        631, 993, 995, 1433, 1521, 1723, 2049, 2375, 2376, 3306, 3389, 5432,
        5900, 6379, 8080, 8081, 8443, 8888, 9000, 9090, 9200, 11211, 27017,
    ]
    # Ports a public website is expected to expose.
    expected = {80, 443}
    # Services that should almost never face the internet.
    risky = {
        23: "Telnet", 21: "FTP", 135: "MS RPC", 139: "NetBIOS", 445: "SMB", 111: "RPC portmapper",
        1433: "SQL Server", 1521: "Oracle DB", 2049: "NFS", 2375: "Docker API (unencrypted)",
        2376: "Docker API", 3306: "MySQL", 3389: "Remote Desktop", 5432: "PostgreSQL",
        5900: "VNC", 6379: "Redis", 9200: "Elasticsearch", 11211: "Memcached", 27017: "MongoDB",
    }
    started = time.monotonic()
    import socket
    from concurrent.futures import ThreadPoolExecutor

    address = target.ips[0] if target.ips else host

    def probe(port: int) -> dict[str, Any] | None:
        try:
            # Connect to the address that passed the scope check (never re-resolve).
            with socket.create_connection((address, port), timeout=1.0) as sock:
                result: dict[str, Any] = {"port": port, "status": "open"}
                if port not in (80, 443, 8080, 8443):
                    try:
                        sock.settimeout(0.8)
                        banner = sock.recv(120)
                        if banner:
                            result["banner"] = banner.decode("utf-8", "replace").strip()[:120]
                    except Exception:
                        pass
                return result
        except Exception:
            return None

    with ThreadPoolExecutor(max_workers=8) as pool:
        open_ports = [r for r in pool.map(probe, top_ports) if r]
    duration = int((time.monotonic() - started) * 1000)
    exposed = [dict(p, service=risky[p["port"]]) for p in open_ports if p["port"] in risky]
    review = [p for p in open_ports if p["port"] not in risky and p["port"] not in expected]
    evidence = {"host": host, "open_ports": open_ports, "scanned_ports": top_ports}
    if exposed:
        names = ", ".join(f"{p['service']} ({p['port']})" for p in exposed)
        return Check(
            id="port_scan_tcp",
            title="Internet-facing services",
            status="fail",
            severity="high",
            summary=(
                f"Sensitive services answer at {host}: {names}."
                if target.is_loopback
                else f"Sensitive services are reachable from the internet: {names}."
            ),
            evidence={**evidence, "sensitive": exposed},
            recommendation="Close these ports at the firewall or restrict them to known addresses or a VPN.",
            duration_ms=duration,
            module="port_scan",
        )
    if review:
        ports = ", ".join(str(p["port"]) for p in review)
        return Check(
            id="port_scan_tcp",
            title="Internet-facing services",
            status="warn",
            severity="low",
            summary=f"Besides the website, these ports answer: {ports}. Confirm each one is meant to be public.",
            evidence=evidence,
            recommendation="Close ports that are not needed; keep the rest patched and authenticated.",
            duration_ms=duration,
            module="port_scan",
        )
    web = ", ".join(str(p["port"]) for p in open_ports) or "none"
    return Check(
        id="port_scan_tcp",
        title="Internet-facing services",
        status="pass",
        severity="info",
        summary=f"Only web ports answer ({web}). No database, remote-access or file-sharing service is exposed.",
        evidence=evidence,
        recommendation="Keep non-web services off the public internet.",
        duration_ms=duration,
        module="port_scan",
    )


def check_service_version(target: Target) -> Check:
    """Service version detection on open ports."""
    started = time.monotonic()
    import socket

    host = target.host
    port = target.port or 80
    evidence = {"host": host, "port": port}

    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(3.0)
        sock.connect((host, port))
        sock.send(b"HEAD / HTTP/1.0\r\n\r\n")
        banner = sock.recv(2048).decode("utf-8", "ignore")
        sock.close()

        # Parse server header
        server = ""
        for line in banner.split("\n"):
            if line.lower().startswith("server:"):
                server = line.split(":", 1)[1].strip()
                break

        evidence["server"] = server
        evidence["banner"] = banner[:500]

        if server:
            return Check(
                id="service_version",
                title="Service version detection",
                status="warn",
                severity="medium",
                summary=f"Service identified: {server} on port {port}.",
                evidence=evidence,
                recommendation="Ensure server version is not exposed in production; hide or obfuscate banners.",
                duration_ms=int((time.monotonic() - started) * 1000),
            )
        return Check(
            id="service_version",
            title="Service version detection",
            status="info",
            severity="info",
            summary=f"Service on port {port} responded but version could not be determined.",
            evidence=evidence,
            recommendation="No specific action needed.",
            duration_ms=int((time.monotonic() - started) * 1000),
        )
    except Exception as e:
        return Check(
            id="service_version",
            title="Service version detection",
            status="unknown",
            severity="info",
            summary=f"Could not connect to service on port {port}: {e}",
            evidence={"error": str(e), "host": host, "port": port},
            recommendation="Verify service is running and accessible.",
            duration_ms=int((time.monotonic() - started) * 1000),
        )


def check_service_tls(target: Target) -> Check:
    """TLS certificate details for HTTPS services."""
    started = time.monotonic()
    import ssl
    import socket
    from datetime import datetime, timezone

    host = target.host
    port = target.port or 443
    evidence = {"host": host, "port": port}

    if target.scheme != "https":
        return Check(
            id="service_tls",
            title="Service TLS certificate",
            status="info",
            severity="info",
            summary="Target is not HTTPS; TLS certificate check skipped.",
            evidence=evidence,
            recommendation="Enable HTTPS for production services.",
            duration_ms=int((time.monotonic() - started) * 1000),
        )

    try:
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        with socket.create_connection((host, port), timeout=5.0) as sock:
            with context.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
                cipher = ssock.cipher()
                version = ssock.version()

        # Parse certificate
        if cert:
            not_after = cert.get("notAfter", "")
            try:
                expiry = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                days_left = (expiry - datetime.now(timezone.utc)).days
            except Exception:
                days_left = None

            subject = dict(x[0] for x in cert.get("subject", []))
            issuer = dict(x[0] for x in cert.get("issuer", []))
            evidence["subject"] = subject
            evidence["issuer"] = issuer
            evidence["expires"] = not_after
            evidence["days_left"] = days_left
            evidence["cipher"] = cipher
            evidence["protocol"] = version

            if days_left is not None and days_left < 30:
                status, severity, summary = "fail", "high", f"TLS certificate expires in {days_left} days."
            elif days_left is not None and days_left < 90:
                status, severity, summary = "warn", "medium", f"TLS certificate expires in {days_left} days."
            else:
                status, severity, summary = "pass", "info", "TLS certificate is valid and not near expiry."

            return Check(
                id="service_tls",
                title="Service TLS certificate",
                status=status,
                severity=severity,
                summary=summary,
                evidence=evidence,
                recommendation="Renew certificates before expiry. Use automated renewal (e.g., Let's Encrypt).",
                duration_ms=int((time.monotonic() - started) * 1000),
            )
        return Check(
            id="service_tls",
            title="Service TLS certificate",
            status="info",
            severity="info",
            summary="No certificate details available.",
            evidence=evidence,
            recommendation="Verify TLS configuration.",
            duration_ms=int((time.monotonic() - started) * 1000),
        )
    except Exception as e:
        return Check(
            id="service_tls",
            title="Service TLS certificate",
            status="unknown",
            severity="info",
            summary=f"Could not retrieve TLS certificate: {e}",
            evidence={"error": str(e), "host": host, "port": port},
            recommendation="Verify HTTPS is enabled and certificate is valid.",
            duration_ms=int((time.monotonic() - started) * 1000),
        )


def check_service_http_title(target: Target) -> Check:
    """Extract HTTP title from web services."""
    started = time.monotonic()
    import requests
    import re

    host = target.host
    port = target.port or (443 if target.scheme == "https" else 80)
    url = f"{target.scheme}://{host}:{port}" if port not in (80, 443) else f"{target.scheme}://{host}"
    evidence = {"host": host, "port": port, "url": url}

    try:
        resp = requests.get(url, timeout=5.0, verify=target.verify_tls, allow_redirects=True)
        body = resp.text
        match = re.search(r"<title>([^<]+)</title>", body, re.IGNORECASE)
        title = match.group(1).strip() if match else "No title found"
        evidence["title"] = title
        evidence["status_code"] = resp.status_code

        return Check(
            id="service_http_title",
            title="Service HTTP title",
            status="info",
            severity="info",
            summary=f"HTTP title: {title}",
            evidence=evidence,
            recommendation="Review page title for information disclosure.",
            duration_ms=int((time.monotonic() - started) * 1000),
        )
    except Exception as e:
        return Check(
            id="service_http_title",
            title="Service HTTP title",
            status="unknown",
            severity="info",
            summary=f"Could not fetch HTTP title: {e}",
            evidence={"error": str(e), "url": url},
            recommendation="Verify web service is accessible.",
            duration_ms=int((time.monotonic() - started) * 1000),
        )


def check_os_fingerprint_tcp(target: Target) -> Check:
    """TCP/IP stack OS fingerprinting."""
    started = time.monotonic()
    import socket

    host = target.host
    port = target.port or 80
    evidence = {"host": host, "port": port, "fingerprint": {}}

    try:
        # Basic TCP fingerprint: window size, MSS, SACK, timestamps
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(3.0)
        sock.connect((host, port))

        # Get TCP options
        try:
            tcp_info = sock.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 256)
            evidence["fingerprint"]["tcp_info_available"] = True
        except Exception:
            evidence["fingerprint"]["tcp_info_available"] = False

        sock.send(b"HEAD / HTTP/1.0\r\n\r\n")
        banner = sock.recv(1024).decode("utf-8", "ignore")
        sock.close()

        # Simple heuristic based on TTL and window size
        os_guess = "Unknown"
        if "Linux" in banner or "nginx" in banner or "Apache" in banner:
            os_guess = "Linux/Unix"
        elif "Microsoft" in banner or "IIS" in banner:
            os_guess = "Windows"
        elif "BSD" in banner:
            os_guess = "BSD"

        evidence["os_guess"] = os_guess
        evidence["banner_snippet"] = banner[:200]

        return Check(
            id="os_fingerprint_tcp",
            title="OS fingerprinting",
            status="info",
            severity="info",
            summary=f"OS guess: {os_guess} (based on HTTP banner and TCP stack)",
            evidence=evidence,
            recommendation="Minimize banner exposure. OS fingerprinting is informational.",
            duration_ms=int((time.monotonic() - started) * 1000),
        )
    except Exception as e:
        return Check(
            id="os_fingerprint_tcp",
            title="OS fingerprinting",
            status="unknown",
            severity="info",
            summary=f"Could not fingerprint OS: {e}",
            evidence={"error": str(e), "host": host, "port": port},
            recommendation="Verify target is reachable.",
            duration_ms=int((time.monotonic() - started) * 1000),
        )


def check_dns_records(target: Target) -> Check:
    """DNS record enumeration for domain targets."""
    started = time.monotonic()
    try:
        import dns.resolver
    except ImportError:
        return Check(
            id="dns_records",
            title="DNS records enumeration",
            status="unknown",
            severity="info",
            summary="dnspython not installed; DNS enumeration unavailable.",
            evidence={"host": target.host},
            recommendation="Install dnspython to enable DNS checks.",
            duration_ms=int((time.monotonic() - started) * 1000),
        )

    host = target.host
    evidence = {"host": host, "records": {}}

    # Only run for domain names, not IPs
    try:
        import ipaddress
        ipaddress.ip_address(host)
        return Check(
            id="dns_records",
            title="DNS records enumeration",
            status="info",
            severity="info",
            summary="Target is an IP address; DNS record enumeration skipped.",
            evidence={"host": host, "note": "DNS enumeration applies to domain names"},
            recommendation="Run this module against a domain name to enumerate records.",
            duration_ms=int((time.monotonic() - started) * 1000),
        )
    except ValueError:
        pass  # It's a domain, continue

    record_types = ["A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA"]
    for rtype in record_types:
        try:
            answers = dns.resolver.resolve(host, rtype, lifetime=5.0)
            evidence["records"][rtype] = [str(a) for a in answers]
        except Exception:
            evidence["records"][rtype] = []

    return Check(
        id="dns_records",
        title="DNS records enumeration",
        status="info",
        severity="info",
        summary=f"Enumerated {sum(len(v) for v in evidence['records'].values())} DNS records for {host}.",
        evidence=evidence,
        recommendation="Review DNS records for information disclosure (e.g., internal hosts in TXT, excessive MX).",
        duration_ms=int((time.monotonic() - started) * 1000),
    )


def check_dns_zone_transfer(target: Target) -> Check:
    """DNS zone transfer attempt."""
    started = time.monotonic()
    try:
        import dns.resolver
        import dns.zone
        import dns.query
    except ImportError:
        return Check(
            id="dns_zone_transfer",
            title="DNS zone transfer",
            status="unknown",
            severity="info",
            summary="dnspython not installed; zone transfer check unavailable.",
            evidence={"host": target.host},
            recommendation="Install dnspython to enable zone transfer check.",
            duration_ms=int((time.monotonic() - started) * 1000),
        )

    host = target.host
    evidence = {"host": host, "zone_transfer_possible": False, "ns_servers": []}

    try:
        import ipaddress
        ipaddress.ip_address(host)
        return Check(
            id="dns_zone_transfer",
            title="DNS zone transfer",
            status="info",
            severity="info",
            summary="Target is an IP address; zone transfer check skipped.",
            evidence=evidence,
            recommendation="Run against a domain name.",
            duration_ms=int((time.monotonic() - started) * 1000),
        )
    except ValueError:
        pass

    try:
        ns_answers = dns.resolver.resolve(host, "NS", lifetime=5.0)
        for ns in ns_answers:
            ns_host = str(ns).rstrip(".")
            evidence["ns_servers"].append(ns_host)
            try:
                zone = dns.zone.from_xfr(dns.query.xfr(ns_host, host, timeout=10.0))
                if zone:
                    evidence["zone_transfer_possible"] = True
                    evidence["zone_records"] = len(list(zone.nodes.keys()))
                    break
            except Exception:
                continue
    except Exception:
        pass

    if evidence["zone_transfer_possible"]:
        return Check(
            id="dns_zone_transfer",
            title="DNS zone transfer",
            status="fail",
            severity="high",
            summary=f"Zone transfer successful for {host} - DNS zone exposed.",
            evidence=evidence,
            recommendation="Disable zone transfers to untrusted servers. Restrict AXFR to authorized secondaries only.",
            duration_ms=int((time.monotonic() - started) * 1000),
        )

    return Check(
        id="dns_zone_transfer",
        title="DNS zone transfer",
        status="pass",
        severity="info",
        summary=f"Zone transfer not possible for {host} (tested {len(evidence['ns_servers'])} NS servers).",
        evidence=evidence,
        recommendation="Zone transfers correctly restricted.",
        duration_ms=int((time.monotonic() - started) * 1000),
    )


def check_dns_subdomains(target: Target) -> Check:
    """Subdomain enumeration using common prefixes."""
    started = time.monotonic()
    try:
        import dns.resolver
    except ImportError:
        return Check(
            id="dns_subdomains",
            title="DNS subdomain enumeration",
            status="unknown",
            severity="info",
            summary="dnspython not installed; subdomain enumeration unavailable.",
            evidence={"host": target.host},
            recommendation="Install dnspython to enable subdomain enumeration.",
            duration_ms=int((time.monotonic() - started) * 1000),
        )

    host = target.host
    evidence = {"host": host, "subdomains_found": []}

    try:
        import ipaddress
        ipaddress.ip_address(host)
        return Check(
            id="dns_subdomains",
            title="DNS subdomain enumeration",
            status="info",
            severity="info",
            summary="Target is an IP address; subdomain enumeration skipped.",
            evidence=evidence,
            recommendation="Run against a domain name.",
            duration_ms=int((time.monotonic() - started) * 1000),
        )
    except ValueError:
        pass

    # Common subdomain prefixes
    common = [
        "www", "mail", "ftp", "localhost", "webmail", "smtp", "pop", "ns1", "ns2",
        "dns", "mx", "admin", "administrator", "test", "dev", "staging", "stage",
        "api", "blog", "shop", "store", "support", "help", "docs", "wiki", "git",
        "svn", "cvs", "jenkins", "ci", "cd", "build", "deploy", "app", "mobile",
        "m", "beta", "alpha", "demo", "sandbox", "qa", "preprod", "prod", "production"
    ]

    for prefix in common:
        subdomain = f"{prefix}.{host}"
        try:
            answers = dns.resolver.resolve(subdomain, "A", lifetime=2.0)
            for a in answers:
                evidence["subdomains_found"].append({"subdomain": subdomain, "ip": str(a)})
        except Exception:
            continue

    return Check(
        id="dns_subdomains",
        title="DNS subdomain enumeration",
        status="info" if not evidence["subdomains_found"] else "warn",
        severity="info" if not evidence["subdomains_found"] else "low",
        summary=f"Found {len(evidence['subdomains_found'])} subdomain(s) for {host}.",
        evidence=evidence,
        recommendation="Review exposed subdomains; ensure non-production environments are not publicly accessible.",
        duration_ms=int((time.monotonic() - started) * 1000),
    )


def check_exploit_template_run(target: Target, enable_lab_proof: bool = False) -> Check:
    """Execute exploit templates against target."""
    started = time.monotonic()
    from scanner.exploit_templates import load_templates
    import asyncio
    from scanner.active_scanner import ExploitScanner
    from httpx import AsyncClient

    templates = load_templates()
    evidence = {"target": target.original, "templates_loaded": len(templates)}

    if not templates:
        return Check(
            id="exploit_template_run",
            title="Active exploit template execution",
            status="info",
            severity="info",
            summary="No exploit templates available.",
            evidence=evidence,
            recommendation="Add templates to scanner/templates/exploits/ directory.",
            duration_ms=int((time.monotonic() - started) * 1000),
        )

    async def run_exploits():
        findings = []
        async with AsyncClient(timeout=10.0, verify=target.verify_tls) as client:
            scanner = ExploitScanner(client, rate_limit=10, timeout=10.0, scope=target.scope)
            findings = await scanner.scan(target.original)
        return findings

    try:
        if not target.is_loopback and target.scope == "configured":
            evidence["skipped"] = "Non-loopback target with configured scope; active exploits skipped."
            return Check(
                id="exploit_template_run",
                title="Active exploit template execution",
                status="info",
                severity="info",
                summary="Active exploit templates skipped: non-loopback target requires explicit authorization.",
                evidence=evidence,
                recommendation="Run active exploits only against authorized loopback/lab targets.",
                duration_ms=int((time.monotonic() - started) * 1000),
            )

        findings = asyncio.run(run_exploits())
        evidence["findings"] = findings
        evidence["templates_executed"] = len(templates)

        if findings:
            return Check(
                id="exploit_template_run",
                title="Active exploit template execution",
                status="confirmed",
                severity="critical",
                summary=f"Exploit templates confirmed {len(findings)} vulnerability(ies) on {target.original}.",
                evidence=evidence,
                recommendation="Remediate confirmed vulnerabilities immediately. Review evidence for each finding.",
                duration_ms=int((time.monotonic() - started) * 1000),
            )
        return Check(
            id="exploit_template_run",
            title="Active exploit template execution",
            status="pass",
            severity="info",
            summary=f"Executed {len(templates)} exploit templates against {target.original}; no vulnerabilities confirmed.",
            evidence=evidence,
            recommendation="No active exploits confirmed. Continue monitoring.",
            duration_ms=int((time.monotonic() - started) * 1000),
        )
    except Exception as e:
        return Check(
            id="exploit_template_run",
            title="Active exploit template execution",
            status="unknown",
            severity="info",
            summary=f"Error executing exploit templates: {e}",
            evidence={"error": str(e), "target": target.original},
            recommendation="Check template configuration and target reachability.",
            duration_ms=int((time.monotonic() - started) * 1000),
        )


def check_sqli_basic(target: Target, path: str) -> Check:
    """Basic SQL injection test."""
    started = time.monotonic()
    import requests

    url = target.base_url + path
    evidence = {"url": url}

    # Basic SQLi payloads
    payloads = ["'", "\"", "OR 1=1--", "OR '1'='1", "' OR '1'='1' --"]
    vulnerable = False
    details = []

    for payload in payloads:
        test_url = f"{url}?id={payload}"
        try:
            resp = requests.get(test_url, timeout=5.0, verify=target.verify_tls)
            # Heuristic: error messages or significant response changes
            if any(err in resp.text.lower() for err in ["sql", "syntax", "mysql", "postgres", "oracle", "sqlite"]):
                vulnerable = True
                details.append({"payload": payload, "evidence": "SQL error in response", "status": resp.status_code})
                break
        except Exception:
            continue

    if vulnerable:
        return Check(
            id="sqli_basic",
            title="SQL injection (basic)",
            status="fail",
            severity="critical",
            summary=f"Potential SQL injection detected at {url}.",
            evidence={**evidence, "details": details},
            recommendation="Use parameterized queries. Validate and sanitize all user inputs.",
            duration_ms=int((time.monotonic() - started) * 1000),
        )
    return Check(
        id="sqli_basic",
        title="SQL injection (basic)",
        status="pass",
        severity="info",
        summary=f"Basic SQL injection tests passed for {url}.",
        evidence=evidence,
        recommendation="Continue using parameterized queries and input validation.",
        duration_ms=int((time.monotonic() - started) * 1000),
    )


def check_xss_reflected(target: Target, path: str) -> Check:
    """Basic reflected XSS test."""
    started = time.monotonic()
    import requests
    import re

    url = target.base_url + path
    evidence = {"url": url}

    xss_payload = "<script>alert('XSS')</script>"
    test_url = f"{url}?q={requests.utils.quote(xss_payload)}"

    try:
        resp = requests.get(test_url, timeout=5.0, verify=target.verify_tls)
        if xss_payload in resp.text:
            return Check(
                id="xss_reflected",
                title="Reflected XSS (basic)",
                status="fail",
                severity="high",
                summary=f"Reflected XSS confirmed at {url} - payload reflected unescaped.",
                evidence={**evidence, "payload": xss_payload, "status": resp.status_code},
                recommendation="Implement output encoding. Use CSP. Validate all reflected inputs.",
                duration_ms=int((time.monotonic() - started) * 1000),
            )
    except Exception:
        pass

    return Check(
        id="xss_reflected",
        title="Reflected XSS (basic)",
        status="pass",
        severity="info",
        summary=f"Basic reflected XSS test passed for {url}.",
        evidence=evidence,
        recommendation="Continue using output encoding and CSP.",
        duration_ms=int((time.monotonic() - started) * 1000),
    )


def check_path_traversal(target: Target, path: str) -> Check:
    """Basic path traversal test."""
    started = time.monotonic()
    import requests

    url = target.base_url + path
    evidence = {"url": url}

    payloads = ["../../etc/passwd", "..\\..\\windows\\system32\\drivers\\etc\\hosts", "....//....//etc/passwd"]
    vulnerable = False
    details = []

    for payload in payloads:
        test_url = f"{url}?file={requests.utils.quote(payload)}"
        try:
            resp = requests.get(test_url, timeout=5.0, verify=target.verify_tls)
            if "root:" in resp.text or "127.0.0.1" in resp.text or "[drivers]" in resp.text:
                vulnerable = True
                details.append({"payload": payload, "evidence": "System file content in response"})
                break
        except Exception:
            continue

    if vulnerable:
        return Check(
            id="path_traversal",
            title="Path traversal (basic)",
            status="fail",
            severity="high",
            summary=f"Potential path traversal at {url}.",
            evidence={**evidence, "details": details},
            recommendation="Validate and sanitize file path inputs. Use allowlists. Restrict file access to intended directories.",
            duration_ms=int((time.monotonic() - started) * 1000),
        )
    return Check(
        id="path_traversal",
        title="Path traversal (basic)",
        status="pass",
        severity="info",
        summary=f"Basic path traversal tests passed for {url}.",
        evidence=evidence,
        recommendation="Continue validating file path inputs.",
        duration_ms=int((time.monotonic() - started) * 1000),
    )


def check_ssrf_basic(target: Target, path: str) -> Check:
    """Basic SSRF test."""
    started = time.monotonic()
    import requests

    url = target.base_url + path
    evidence = {"url": url}

    # First, fetch the baseline response to detect SPA fallback behavior
    baseline_resp = None
    try:
        baseline_resp = requests.get(url, timeout=5.0, verify=target.verify_tls)
    except Exception:
        pass

    # Test for SSRF via common parameters
    payloads = [
        "http://127.0.0.1:22",  # Internal SSH
        "http://169.254.169.254/latest/meta-data/",  # AWS metadata
        "http://localhost:8080",
        "file:///etc/passwd"
    ]
    vulnerable = False
    details = []

    for payload in payloads:
        test_url = f"{url}?url={requests.utils.quote(payload)}"
        try:
            resp = requests.get(test_url, timeout=5.0, verify=target.verify_tls)
            if resp.status_code == 200 and len(resp.text) > 100:
                # Check if this is just the SPA fallback (same as baseline)
                is_spa_fallback = False
                if baseline_resp and baseline_resp.status_code == 200:
                    # Compare response lengths and content similarity
                    if abs(len(resp.text) - len(baseline_resp.text)) < 200:
                        # Likely same SPA fallback page
                        is_spa_fallback = True
                    # Also check for common SPA markers
                    if "<div id=\"root\"></div>" in resp.text and "<div id=\"root\"></div>" in baseline_resp.text:
                        is_spa_fallback = True

                if not is_spa_fallback:
                    vulnerable = True
                    details.append({"payload": payload, "status": resp.status_code, "response_len": len(resp.text)})
                    break
        except Exception:
            continue

    if vulnerable:
        return Check(
            id="ssrf_basic",
            title="SSRF (basic)",
            status="fail",
            severity="high",
            summary=f"Potential SSRF at {url} - internal service accessible.",
            evidence={**evidence, "details": details},
            recommendation="Validate and sanitize URLs. Block internal IPs. Use allowlists for external requests.",
            duration_ms=int((time.monotonic() - started) * 1000),
        )
    return Check(
        id="ssrf_basic",
        title="SSRF (basic)",
        status="pass",
        severity="info",
        summary=f"Basic SSRF tests passed for {url}.",
        evidence=evidence,
        recommendation="Continue validating and restricting outbound requests.",
        duration_ms=int((time.monotonic() - started) * 1000),
    )


def check_rce_basic(target: Target, path: str) -> Check:
    """Basic RCE test."""
    started = time.monotonic()
    import requests

    url = target.base_url + path
    evidence = {"url": url}

    # Test for command injection
    payloads = [";id", "|id", "`id`", "$(id)", "||id"]
    vulnerable = False
    details = []

    for payload in payloads:
        test_url = f"{url}?cmd={requests.utils.quote(payload)}"
        try:
            resp = requests.get(test_url, timeout=5.0, verify=target.verify_tls)
            if "uid=" in resp.text and "gid=" in resp.text:
                vulnerable = True
                details.append({"payload": payload, "evidence": "Command output in response"})
                break
        except Exception:
            continue

    if vulnerable:
        return Check(
            id="rce_basic",
            title="Remote code execution (basic)",
            status="fail",
            severity="critical",
            summary=f"Potential RCE at {url} - command execution confirmed.",
            evidence={**evidence, "details": details},
            recommendation="Never pass user input to shell commands. Use allowlists. Avoid shell=True in subprocess.",
            duration_ms=int((time.monotonic() - started) * 1000),
        )
    return Check(
        id="rce_basic",
        title="Remote code execution (basic)",
        status="pass",
        severity="info",
        summary=f"Basic RCE tests passed for {url}.",
        evidence=evidence,
        recommendation="Continue avoiding shell command execution with user input.",
        duration_ms=int((time.monotonic() - started) * 1000),
    )


def summarize(
    checks: list[Check],
    target: Target,
    meta: dict[str, Any],
    modules: list[str],
) -> dict[str, Any]:
    # "findings" in the report include items that need attention (fail/warn/confirmed)
    findings = [check for check in checks if check.status in ("fail", "warn", "confirmed")]
    findings.sort(
        key=lambda check: (
            SEVERITY_ORDER.get(check.severity, 0),
            STATUS_ORDER.get(check.status, 0),
        ),
        reverse=True,
    )
    # Risk/headline reflect actual vulnerabilities only (fail/confirmed). Warnings
    # are hardening indicators tracked separately to avoid inflating risk.
    vulnerable = [check for check in checks if check.status in ("fail", "confirmed")]
    vulnerable.sort(
        key=lambda check: (
            SEVERITY_ORDER.get(check.severity, 0),
            STATUS_ORDER.get(check.status, 0),
        ),
        reverse=True,
    )
    risk = vulnerable[0].severity if vulnerable else "info"
    try:
        # Risk reflects proven exposures only; hardening gaps (headers, banners,
        # TLS versions, email policy) don't make a site "high risk" on their own.
        from scanner.posture import assess, exposure_risk

        plain = [{"id": c.id, "status": c.status, "severity": c.severity} for c in checks]
        risk = exposure_risk(plain)
        posture = assess(plain)
    except ImportError:  # verifier used on its own, without the scanner package
        posture = None
    severity_counts = {level: 0 for level in ("critical", "high", "medium", "low", "info")}
    status_counts = {value: 0 for value in ("pass", "warn", "fail", "confirmed", "unknown", "info")}
    for check in checks:
        severity_counts[check.severity] = severity_counts.get(check.severity, 0) + 1
        status_counts[check.status] = status_counts.get(check.status, 0) + 1
    affected = status_counts.get("fail", 0) + status_counts.get("confirmed", 0)
    indicators = status_counts.get("warn", 0)
    headline = posture["headline"] if posture else {
        "critical": "Critical exposure found — remediate immediately",
        "high": "High-risk findings need attention",
        "medium": "Medium-risk hardening issues found",
        "low": "Low-risk hardening opportunities found",
        "info": "No confirmed vulnerabilities from available signals",
    }.get(risk, "Review the findings")
    summary: dict[str, Any] = {
        "risk": risk,
        "headline": headline,
        "counts": {
            "total": len(checks),
            "findings": len(findings),
            "affected": affected,
            "indicators": indicators,
            "passed": status_counts.get("pass", 0),
            "informational": status_counts.get("info", 0) + status_counts.get("unknown", 0),
        },
        "severity_counts": severity_counts,
        "status_counts": status_counts,
        "findings": [check.as_dict() for check in findings],
        "modules": modules,
        "target": {
            "url": target.original,
            "resolved_ips": target.ips,
            "loopback": target.is_loopback,
            "php_version": meta.get("php_version"),
            "sapi": meta.get("sapi"),
        },
    }

    version_check = next((check for check in checks if check.id == "version"), None)
    if version_check is not None:
        upload_check = next((check for check in checks if check.id == "upload_progress"), None)
        session_check = next((check for check in checks if check.id == "session_id_injection"), None)
        session_exposure = next((check for check in checks if check.id == "session_exposure"), None)
        upload_indicator = (upload_check is not None and upload_check.status == "warn") or (
            session_check is not None and session_check.status == "warn"
        )
        session_indicator = session_exposure is not None and session_exposure.status == "warn"
        version_affected = version_check.status == "fail"
        cve_results: dict[str, dict[str, str]] = {}
        for cve_id in vulnerability_cve_ids("php2shell"):
            if version_affected and (upload_indicator or session_indicator):
                cve_status = "likely"
                detail = version_check.summary + " A session-related exposure indicator was also observed."
            elif version_affected:
                cve_status = "affected"
                detail = version_check.summary
            elif version_check.status == "pass":
                cve_status = "fixed"
                detail = version_check.summary
            else:
                cve_status = "unknown"
                detail = version_check.summary
            cve_results[cve_id] = {"status": cve_status, "detail": detail}
        summary["cves"] = cve_results
    chain_a = next((check for check in checks if check.id == "lab_chain_a"), None)
    if chain_a is not None:
        lab_status = "skipped"
        if chain_a.status == "confirmed":
            lab_status = "confirmed"
        elif chain_a.status == "fail":
            lab_status = "not_confirmed"
        summary["lab_chain_a"] = {"status": lab_status, "detail": chain_a.summary}
    return summary


SENSITIVE_PAIR_RE = re.compile(
    r"(?i)\b("
    r"phpsessid|jsessionid|asp\.net_sessionid|sessionid|session_id|"
    r"token|access_token|refresh_token|password|passwd|secret|"
    r"api[_-]?key|csrf|xsrf"
    r")\b(\s*[=:]\s*)([^\s;&\"'<>]+)"
)
BEARER_TOKEN_RE = re.compile(r"(?i)\b(Bearer\s+)[A-Za-z0-9._~+/=-]+")
SENSITIVE_TEXT_KEYS = {
    "body",
    "body_head",
    "body_snippet",
    "response_body",
    "request_body",
}
SENSITIVE_COOKIE_KEYS = {"set_cookie", "php_cookies"}
SENSITIVE_HEADER_NAMES = {"cookie", "set-cookie", "authorization", "proxy-authorization"}


def redact_sensitive_text(value: str) -> str:
    text = BEARER_TOKEN_RE.sub(r"\1[redacted]", str(value))
    return SENSITIVE_PAIR_RE.sub(r"\1\2[redacted]", text)


def redact_cookie_value(value: str) -> str:
    parts = str(value).split(";")
    first = parts[0]
    name, separator, _ = first.partition("=")
    if separator:
        parts[0] = f"{name.strip()}=[redacted]"
    else:
        parts[0] = "[redacted]"
    return ";".join(parts)


def _sanitize_headers(headers: dict[str, Any]) -> dict[str, Any]:
    sanitized: dict[str, Any] = {}
    for key, value in headers.items():
        lowered = str(key).lower()
        if lowered == "set-cookie" and isinstance(value, str):
            sanitized[key] = redact_cookie_value(value)
        elif lowered in SENSITIVE_HEADER_NAMES:
            sanitized[key] = "[redacted]"
        elif isinstance(value, (dict, list)):
            sanitized[key] = _sanitize_node(value, lowered)
        else:
            sanitized[key] = value
    return sanitized


def _sanitize_node(value: Any, key: str = "") -> Any:
    lowered = key.lower()
    if isinstance(value, dict):
        sanitized: dict[str, Any] = {}
        for child_key, child_value in value.items():
            child_lowered = str(child_key).lower()
            if child_lowered == "headers" and isinstance(child_value, dict):
                sanitized[child_key] = _sanitize_headers(child_value)
            else:
                sanitized[child_key] = _sanitize_node(child_value, child_lowered)
        return sanitized
    if isinstance(value, list):
        return [_sanitize_node(item, lowered) for item in value]
    if isinstance(value, str):
        if lowered in SENSITIVE_TEXT_KEYS:
            return redact_sensitive_text(value)
        if lowered in SENSITIVE_COOKIE_KEYS:
            return redact_cookie_value(value)
        if lowered in SENSITIVE_HEADER_NAMES:
            return "[redacted]"
    return value


def sanitize_report(report: dict[str, Any]) -> dict[str, Any]:
    """Remove live credentials and session identifiers before storage or display."""
    return _sanitize_node(copy.deepcopy(report))


# --------------------------------------------------------------------------
# AI-generated / vibe-coded application vulnerability checks
# --------------------------------------------------------------------------
# These modules target patterns that LLMs consistently miss or get wrong,
# new AI feature attack surfaces, and supply chain risks from AI-suggested
# packages. They complement the existing web/app/infrastructure checks.
# --------------------------------------------------------------------------


def check_secrets_exposure(target: Target) -> Check:
    """Find live credentials in what the site ships to browsers.

    Reads the home page, the scripts it loads from the same site, and common
    config file paths. Provider keys with a recognisable format (OpenAI,
    Anthropic, Google, AWS, Stripe, GitHub, Slack) are reported as critical;
    generic `apiKey = "..."` assignments only when the value looks real.
    """
    started = time.monotonic()
    provider_patterns = [
        (r"sk-ant-(?:api|admin)\d{2}-[A-Za-z0-9_\-]{80,}", "Anthropic API key"),
        (r"sk-(?:proj|svcacct|admin)-[A-Za-z0-9_\-]{40,}", "OpenAI API key"),
        (r"\bsk-[A-Za-z0-9]{48}\b", "OpenAI API key"),
        (r"\bAIza[0-9A-Za-z_\-]{35}\b", "Google API key"),
        (r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b", "AWS access key ID"),
        (r"\bsk_live_[0-9a-f]{40}\b", "Paystack live secret key"),
        (r"\bsk_live_[0-9A-Za-z]{24,}\b", "Stripe live secret key"),
        (r"\brk_live_[0-9A-Za-z]{24,}\b", "Stripe restricted key"),
        (r"\bgh[pousr]_[A-Za-z0-9]{36,}\b", "GitHub token"),
        (r"\bxox[baprs]-[A-Za-z0-9-]{20,}\b", "Slack token"),
        (r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----", "Private key"),
    ]
    generic = re.compile(
        r"(?i)\b(api[_-]?key|secret[_-]?key|client[_-]?secret|access[_-]?token|jwt[_-]?secret)\b"
        r"\s*[:=]\s*['\"]([^'\"\s]{20,})['\"]"
    )
    placeholder = re.compile(
        r"(?i)(placeholder|example|sample|dummy|changeme|change_me|your[_-]|xxxx|unused|redacted|"
        r"insert|replace|todo|test[_-]?key|<|\$\{|process\.env|import\.meta|\*\*\*)"
    )

    def entropy(value: str) -> float:
        from math import log2
        counts = {ch: value.count(ch) for ch in set(value)}
        return -sum(c / len(value) * log2(c / len(value)) for c in counts.values())

    urls = [target.base_url + "/"]
    home = request_once("GET", urls[0], timeout=6.0, verify_tls=target.verify_tls)
    for src in re.findall(r"<script[^>]+src=['\"]([^'\"]+)['\"]", home.get("body") or "", re.IGNORECASE)[:15]:
        absolute = urljoin(urls[0], src)
        if urlsplit(absolute).netloc == urlsplit(target.base_url).netloc:
            urls.append(absolute)
    for path in ("/.env", "/.env.local", "/.env.production", "/config.js", "/env.js", "/settings.js"):
        urls.append(target.base_url + path)

    hits: list[dict[str, Any]] = []
    seen: set[str] = set()
    checked = 0
    for url in dict.fromkeys(urls):
        timeout = _budget_timeout(6.0)
        if timeout is None:
            break
        resp = home if url == urls[0] else request_once("GET", url, timeout=timeout, verify_tls=target.verify_tls, max_body=2_000_000)
        if url != urls[0] and looks_missing(target, resp):
            continue
        body = resp.get("body") or ""
        if not body:
            continue
        checked += 1
        for pattern, label in provider_patterns:
            for m in re.finditer(pattern, body):
                value = m.group(0)
                if value in seen or placeholder.search(body[max(0, m.start() - 30): m.end() + 10]):
                    continue
                seen.add(value)
                hits.append({"url": url, "type": label, "value": _mask_secret(value), "confidence": "high"})
        for m in generic.finditer(body):
            value = m.group(2)
            if value in seen or placeholder.search(value) or entropy(value) < 3.5:
                continue
            seen.add(value)
            hits.append({"url": url, "type": m.group(1), "value": _mask_secret(value), "confidence": "medium"})
    duration = int((time.monotonic() - started) * 1000)
    evidence = {"hits": hits[:10], "files_checked": checked}
    strong = [h for h in hits if h["confidence"] == "high"]
    if hits:
        kinds = ", ".join(sorted({h["type"] for h in hits}))
        return Check(
            id="secrets_exposure",
            title="Secrets in client-side code",
            status="fail" if strong else "warn",
            severity="critical" if strong else "medium",
            summary=(
                f"Live-looking credentials are shipped to every visitor: {kinds}."
                if strong
                else f"Values that look like credentials are shipped to browsers ({kinds}). Confirm they are public keys."
            ),
            evidence=evidence,
            recommendation=(
                "Rotate the key now, then move the call that needs it behind your server. "
                "Browser code can never keep a secret."
            ),
            duration_ms=duration,
            module="secrets_exposure",
        )
    return Check(
        id="secrets_exposure",
        title="Secrets in client-side code",
        status="pass",
        severity="info",
        summary=f"No credentials found in the page, its {max(0, checked - 1)} same-site script(s) or common config paths.",
        evidence=evidence,
        recommendation="Keep secret scanning in CI so keys never reach a build.",
        duration_ms=duration,
        module="secrets_exposure",
    )


def check_insecure_auth_patterns(target: Target, meta: dict[str, Any]) -> Check:
    """Weak authentication patterns visible from outside."""
    started = time.monotonic()
    issues: list[tuple[str, str]] = []  # (severity, text)
    body = meta.get("body_head") or ""
    headers = meta.get("headers") or {}
    cookies = meta.get("set_cookie") or []
    if target.scheme == "http" and "basic" in (_get_header(headers, "WWW-Authenticate") or "").lower():
        issues.append(("high", "Basic authentication over plain HTTP exposes passwords in transit."))
    for cookie in cookies:
        name = cookie.split("=", 1)[0].strip().lower()
        if not any(k in name for k in ("session", "auth", "token", "jwt", "sid")):
            continue
        attrs = cookie.lower()
        missing = [flag for flag in ("secure", "httponly", "samesite") if flag not in attrs]
        if missing:
            issues.append(("medium", f"Session cookie '{name}' is missing: {', '.join(missing)}."))
    if re.search(r"localStorage\.setItem\(\s*['\"][^'\"]*(jwt|token)[^'\"]*['\"]", body, re.IGNORECASE):
        issues.append(("low", "A token is stored in localStorage, where any injected script can read it."))
    # Rate limiting can only be judged where a sign-in endpoint really exists,
    # and one request cannot prove it is absent, so this is a note, not a finding.
    found_endpoint = ""
    for path in ("/login", "/signin", "/api/login", "/api/auth/login", "/auth/login", "/api/auth/signin"):
        timeout = _budget_timeout(3.0)
        if timeout is None:
            break
        resp = request_once("POST", target.base_url + path, timeout=timeout, verify_tls=target.verify_tls, data="{}",
                            headers={"Content-Type": "application/json"})
        if looks_missing(target, resp):
            continue
        found_endpoint = path
        hdrs = {k.lower() for k in (resp.get("headers") or {})}
        if not any(h.startswith(("ratelimit", "x-ratelimit", "retry-after")) for h in hdrs):
            issues.append(("info", f"No rate-limit headers on {path}. Confirm repeated failed sign-ins are slowed or blocked."))
        break
    duration = int((time.monotonic() - started) * 1000)
    evidence = {"issues": [text for _, text in issues], "sign_in_endpoint": found_endpoint}
    order = ["info", "low", "medium", "high"]
    worst = max((sev for sev, _ in issues), key=order.index, default="info")
    if worst != "info":
        return Check(
            id="insecure_auth_patterns",
            title="Authentication weaknesses",
            status="warn",
            severity=worst,
            summary=" ".join(text for sev, text in issues if sev != "info"),
            evidence=evidence,
            recommendation=(
                "Mark session cookies Secure, HttpOnly and SameSite; keep tokens out of localStorage; "
                "never send Basic auth over HTTP; throttle failed sign-ins."
            ),
            duration_ms=duration,
            module="insecure_auth_patterns",
        )
    return Check(
        id="insecure_auth_patterns",
        title="Authentication weaknesses",
        status="pass" if not issues else "info",
        severity="info",
        summary=issues[0][1] if issues else "No authentication weaknesses visible from outside.",
        evidence=evidence,
        recommendation="Throttle failed sign-ins and keep session cookies locked down.",
        duration_ms=duration,
        module="insecure_auth_patterns",
    )


def check_prototype_pollution(target: Target) -> Check:
    """Detect prototype pollution sinks in JavaScript dependencies."""
    started = time.monotonic()
    sinks = [
        "__proto__",
        "constructor.prototype",
        "Object.prototype",
        "Object.assign",
        "_.merge",
        "_.defaultsDeep",
        "$.extend",
        "jQuery.extend",
        "lodash.merge",
        "mergeDeep",
        "deepmerge",
    ]
    evidence = {"sinks_found": [], "files_checked": 0}
    js_urls = [
        target.base_url + "/main.js",
        target.base_url + "/bundle.js",
        target.base_url + "/vendor.js",
        target.base_url + "/app.js",
        target.base_url + "/chunk-vendors.js",
    ]
    for url in js_urls:
        timeout = _budget_timeout(5.0)
        if timeout is None:
            break
        response = request_once("GET", url, timeout=timeout, verify_tls=target.verify_tls)
        body = response["body"] or ""
        if not body or len(body) > 3_000_000:
            continue
        evidence["files_checked"] += 1
        for sink in sinks:
            if sink in body:
                evidence["sinks_found"].append({"url": url, "sink": sink})
    duration = int((time.monotonic() - started) * 1000)
    if evidence["sinks_found"]:
        return Check(
            id="prototype_pollution",
            title="Prototype pollution sinks",
            status="warn",
            severity="high",
            summary=f"Found {len(evidence['sinks_found'])} potential prototype pollution sink(s).",
            evidence=evidence,
            recommendation=(
                "Audit third-party libraries for known prototype pollution CVEs. "
                "Use Object.freeze(Object.prototype) in critical code. "
                "Prefer Map/Set over plain objects for untrusted input. "
                "Run npm audit and update dependencies regularly."
            ),
            duration_ms=duration,
            module="prototype_pollution",
        )
    return Check(
        id="prototype_pollution",
        title="Prototype pollution sinks",
        status="pass",
        severity="info",
        summary="No obvious prototype pollution sinks detected in main bundles.",
        evidence=evidence,
        recommendation="Monitor dependency updates for prototype pollution fixes.",
        duration_ms=duration,
        module="prototype_pollution",
    )


def check_dom_clobbering(target: Target, meta: dict[str, Any]) -> Check:
    """Detect DOM clobbering vulnerabilities in page markup."""
    started = time.monotonic()
    body = meta.get("body_head") or ""
    evidence = {"issues": []}
    # Check for named forms/elements that could clobber globals
    named_forms = re.findall(r'<form\s+[^>]*name=["\']([^"\']+)["\']', body, re.IGNORECASE)
    named_inputs = re.findall(r'<input\s+[^>]*name=["\']([^"\']+)["\']', body, re.IGNORECASE)
    named_elements = re.findall(r'(?:id|name)=["\']([^"\']+)["\']', body, re.IGNORECASE)
    dangerous_names = [
        "config",
        "settings",
        "options",
        "data",
        "params",
        "query",
        "url",
        "path",
        "location",
        "origin",
        "document",
        "window",
        "navigator",
        "screen",
        "history",
        "crypto",
        "console",
        "performance",
        "localStorage",
        "sessionStorage",
        "indexedDB",
        "fetch",
        "EventTarget",
        "Node",
        "Element",
        "HTMLElement",
    ]
    for name in named_forms + named_inputs + named_elements:
        if name.lower() in [d.lower() for d in dangerous_names]:
            evidence["issues"].append(f"Named element '{name}' could clobber global property.")
    # Check for form names matching critical properties
    for name in named_forms:
        if name.lower() in ["action", "method", "target", "encoding", "enctype"]:
            evidence["issues"].append(f"Form name '{name}' shadows HTMLFormElement property.")
    duration = int((time.monotonic() - started) * 1000)
    if evidence["issues"]:
        return Check(
            id="dom_clobbering",
            title="DOM clobbering risks",
            status="warn",
            severity="medium",
            summary=f"Found {len(evidence['issues'])} potential DOM clobbering vector(s).",
            evidence=evidence,
            recommendation=(
                "Avoid using id/name attributes that shadow built-in globals. "
                "Use data-* attributes for custom data. "
                "Review forms and inputs for names matching native properties. "
                "Consider CSP 'trusted-types' directive."
            ),
            duration_ms=duration,
            module="dom_clobbering",
        )
    return Check(
        id="dom_clobbering",
        title="DOM clobbering risks",
        status="pass",
        severity="info",
        summary="No obvious DOM clobbering vectors detected.",
        evidence=evidence,
        recommendation="Use data-* attributes instead of id/name for application state.",
        duration_ms=duration,
        module="dom_clobbering",
    )


def check_jwt_issues(target: Target, meta: dict[str, Any]) -> Check:
    """Detect common JWT misconfigurations."""
    started = time.monotonic()
    evidence = {"issues": []}
    cookies = meta.get("set_cookie") or []
    auth_header = _get_header(meta.get("headers") or {}, "Authorization") or ""
    # Check JWT in Authorization header
    if auth_header.lower().startswith("bearer "):
        token = auth_header[7:].strip()
        parts = token.split(".")
        if len(parts) == 3:
            try:
                import base64
                import json
                header_json = base64.urlsafe_b64decode(parts[0] + "==").decode("utf-8")
                header = json.loads(header_json)
                if header.get("alg") == "none":
                    evidence["issues"].append("JWT uses 'none' algorithm (critical).")
                if header.get("alg", "").startswith("HS"):
                    evidence["issues"].append("JWT uses symmetric algorithm (HS*) — ensure strong secret.")
                if "kid" not in header:
                    evidence["issues"].append("JWT missing 'kid' header (key rotation harder).")
            except Exception:
                evidence["issues"].append("JWT header could not be decoded.")
    # Check JWT in cookies
    for cookie in cookies:
        if "eyJ" in cookie and len(cookie) > 50:
            try:
                token_match = re.search(r"([A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)", cookie)
                if token_match:
                    token = token_match.group(1)
                    parts = token.split(".")
                    if len(parts) == 3:
                        import base64
                        import json
                        header_json = base64.urlsafe_b64decode(parts[0] + "==").decode("utf-8")
                        header = json.loads(header_json)
                        if header.get("alg") == "none":
                            evidence["issues"].append("JWT in cookie uses 'none' algorithm (critical).")
            except Exception:
                pass
    # Check for missing expiration claim in any visible JWT
    body = meta.get("body_head") or ""
    jwt_matches = re.findall(r"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+", body)
    for token in jwt_matches[:5]:
        parts = token.split(".")
        if len(parts) == 3:
            try:
                import base64
                import json
                payload_json = base64.urlsafe_b64decode(parts[1] + "==").decode("utf-8")
                payload = json.loads(payload_json)
                if "exp" not in payload:
                    evidence["issues"].append("JWT missing expiration claim (exp).")
                if "nbf" not in payload:
                    evidence["issues"].append("JWT missing not-before claim (nbf).")
            except Exception:
                pass
    duration = int((time.monotonic() - started) * 1000)
    if evidence["issues"]:
        return Check(
            id="jwt_issues",
            title="JWT misconfigurations",
            status="warn",
            severity="high",
            summary=f"Found {len(evidence['issues'])} JWT issue(s).",
            evidence=evidence,
            recommendation=(
                "Never use 'none' algorithm. Use RS256/ES256 with key rotation (kid). "
                "Always include exp and nbf claims. Store JWTs in HttpOnly Secure cookies. "
                "Validate audience (aud) and issuer (iss) claims server-side."
            ),
            duration_ms=duration,
            module="jwt_issues",
        )
    return Check(
        id="jwt_issues",
        title="JWT misconfigurations",
        status="pass",
        severity="info",
        summary="No obvious JWT misconfigurations detected in visible tokens.",
        evidence=evidence,
        recommendation="Enforce algorithm allowlist, expiration, and audience validation server-side.",
        duration_ms=duration,
        module="jwt_issues",
    )


def check_ai_feature_risks(target: Target, meta: dict[str, Any]) -> Check:
    """Find AI/LLM endpoints that answer without authentication.

    A path only counts when the site answers it differently from a URL that
    cannot exist, so catch-all pages, 404s and WAF challenges are ignored.
    """
    started = time.monotonic()
    ai_paths = [
        "/api/chat", "/api/completion", "/api/completions", "/api/generate", "/api/embeddings",
        "/api/rag", "/api/llm", "/api/ai", "/api/prompt", "/api/openai", "/api/anthropic",
        "/api/gemini", "/v1/chat/completions", "/v1/completions", "/v1/embeddings", "/v1/messages",
    ]
    open_endpoints: list[dict[str, Any]] = []
    protected: list[dict[str, Any]] = []
    for path in ai_paths:
        timeout = _budget_timeout(3.0)
        if timeout is None:
            break
        resp = request_once("GET", target.base_url + path, timeout=timeout, verify_tls=target.verify_tls)
        if looks_missing(target, resp):
            continue
        status = int(resp.get("status") or 0)
        entry = {"path": path, "status": status}
        if status in (401, 403):
            protected.append(entry)
        elif status in (200, 400, 405, 415, 422):
            # 400/405/415/422 mean the route exists and wants a different request.
            open_endpoints.append(entry)
    body = (meta.get("body_head") or "").lower()
    leaks = [
        marker
        for marker in ("system_prompt", "systemprompt", "prompt_template", "ignore previous instructions")
        if marker in body
    ]
    evidence = {"open_endpoints": open_endpoints, "protected_endpoints": protected, "page_markers": leaks}
    duration = int((time.monotonic() - started) * 1000)
    if open_endpoints:
        paths = ", ".join(e["path"] for e in open_endpoints)
        return Check(
            id="ai_feature_risks",
            title="AI/LLM endpoints",
            status="warn",
            severity="medium",
            summary=f"AI endpoints answer without signing in: {paths}. Anyone can call them and spend your model budget.",
            evidence=evidence,
            recommendation=(
                "Require authentication and per-user rate limits on AI endpoints, cap tokens per request, "
                "and keep system prompts on the server."
            ),
            duration_ms=duration,
            module="ai_feature_risks",
        )
    if leaks:
        return Check(
            id="ai_feature_risks",
            title="AI/LLM endpoints",
            status="warn",
            severity="low",
            summary="The page source mentions prompt configuration (" + ", ".join(leaks) + "). Check that no system prompt is shipped to browsers.",
            evidence=evidence,
            recommendation="Keep system prompts and prompt templates on the server.",
            duration_ms=duration,
            module="ai_feature_risks",
        )
    return Check(
        id="ai_feature_risks",
        title="AI/LLM endpoints",
        status="pass",
        severity="info",
        summary=(
            f"{len(protected)} AI endpoint(s) found, all requiring sign-in."
            if protected
            else "No AI endpoints answer at the usual paths."
        ),
        evidence=evidence,
        recommendation="Keep AI endpoints authenticated and rate-limited.",
        duration_ms=duration,
        module="ai_feature_risks",
    )


def check_supply_chain_risks(target: Target) -> Check:
    """Dependency manifests or lockfiles that are publicly downloadable.

    An exposed lockfile lists exact package versions, which lets anyone match
    the site to known vulnerabilities. Files only count when the response is
    the real file, not the site's catch-all page or a challenge.
    """
    started = time.monotonic()
    paths = [
        "/package.json", "/package-lock.json", "/yarn.lock", "/pnpm-lock.yaml", "/requirements.txt",
        "/Pipfile.lock", "/poetry.lock", "/composer.json", "/composer.lock", "/go.mod", "/go.sum",
        "/Gemfile.lock", "/Cargo.lock", "/pom.xml", "/build.gradle",
    ]
    exposed: list[dict[str, Any]] = []
    for path in paths:
        timeout = _budget_timeout(3.0)
        if timeout is None:
            break
        resp = request_once("GET", target.base_url + path, timeout=timeout, verify_tls=target.verify_tls)
        if looks_missing(target, resp) or looks_like_html(resp) or int(resp.get("status") or 0) != 200:
            continue
        body = resp.get("body") or ""
        if path.endswith(".json"):
            try:
                data = json.loads(body)
            except ValueError:
                continue
            if not isinstance(data, dict):
                continue
            count = sum(len(data.get(k) or {}) for k in ("dependencies", "devDependencies", "packages", "require"))
        else:
            count = sum(1 for line in body.splitlines() if line.strip() and not line.lstrip().startswith("#"))
        exposed.append({"path": path, "entries": count, "bytes": len(body)})
    duration = int((time.monotonic() - started) * 1000)
    if exposed:
        files = ", ".join(e["path"] for e in exposed)
        lock = any(e["path"].endswith((".lock", "-lock.json", ".sum", "lock.yaml")) for e in exposed)
        return Check(
            id="supply_chain_risks",
            title="Dependency files exposed",
            status="warn",
            severity="medium" if lock else "low",
            summary=f"Anyone can download {files}, which list the exact packages and versions this site runs.",
            evidence={"exposed": exposed},
            recommendation="Stop serving dependency files from the web root, and run a dependency audit (npm audit, pip-audit) in CI.",
            duration_ms=duration,
            module="supply_chain_risks",
        )
    return Check(
        id="supply_chain_risks",
        title="Dependency files exposed",
        status="pass",
        severity="info",
        summary="No dependency manifests or lockfiles are publicly downloadable.",
        evidence={"paths_checked": len(paths)},
        recommendation="Keep build files out of the web root.",
        duration_ms=duration,
        module="supply_chain_risks",
    )


def check_client_side_validation(target: Target, meta: dict[str, Any]) -> Check:
    """Detect over-reliance on client-side validation (common in AI-generated code)."""
    started = time.monotonic()
    evidence = {"issues": [], "forms_found": 0}
    body = meta.get("body_head") or ""
    # Count forms
    forms = re.findall(r"<form[^>]*>", body, re.IGNORECASE)
    evidence["forms_found"] = len(forms)
    # Check for client-only validation patterns
    client_validation = [
        ("required", "HTML5 required attribute only"),
        ("pattern=", "HTML5 pattern attribute only"),
        ("minlength", "HTML5 minlength only"),
        ("maxlength", "HTML5 maxlength only"),
        ("type=\"email\"", "HTML5 email type only"),
        ("type=\"number\"", "HTML5 number type only"),
        ("type=\"url\"", "HTML5 url type only"),
        ("oninput", "Inline oninput validation"),
        ("onchange", "Inline onchange validation"),
        ("onsubmit", "Inline onsubmit validation"),
        ("validate", "Client-side validate() function"),
        ("validator", "Client-side validator library"),
        ("joi(", "Joi validation (client)"),
        ("yup.", "Yup validation (client)"),
        ("zod.", "Zod validation (client)"),
    ]
    has_server_hints = False
    server_indicators = ["/api/", "fetch(", "axios", "XMLHttpRequest", "POST", "PUT", "PATCH", "DELETE"]
    for ind in server_indicators:
        if ind.lower() in body.lower():
            has_server_hints = True
            break
    for pattern, label in client_validation:
        if pattern in body:
            evidence["issues"].append(f"Client-side only: {label}")
    if evidence["forms_found"] > 0 and not has_server_hints:
        evidence["issues"].append("Forms present but no visible server-side submission endpoints")
    duration = int((time.monotonic() - started) * 1000)
    if evidence["issues"]:
        return Check(
            id="client_side_validation",
            title="Over-reliance on client-side validation",
            status="warn",
            severity="medium",
            summary=f"Found {len(evidence['issues'])} client-side-only validation indicator(s) across {evidence['forms_found']} form(s).",
            evidence=evidence,
            recommendation=(
                "Client-side validation is for UX only — never for security. "
                "Always validate and sanitize on the server. "
                "Use the same validation schema on client and server (shared types). "
                "Implement rate limiting and input sanitization server-side. "
                "Never trust client-provided data including Content-Type, headers, or origin."
            ),
            duration_ms=duration,
            module="client_side_validation",
        )
    return Check(
        id="client_side_validation",
        title="Over-reliance on client-side validation",
        status="pass",
        severity="info",
        summary=f"No obvious client-side-only validation patterns across {evidence['forms_found']} form(s).",
        evidence=evidence,
        recommendation="Maintain server-side validation as the source of truth.",
        duration_ms=duration,
        module="client_side_validation",
    )


def check_crypto_weaknesses(target: Target, meta: dict[str, Any]) -> Check:
    """Weak cryptography visible in the page's own scripts.

    Only code-shaped uses count (for example ``CryptoJS.MD5(`` or
    ``createCipheriv('des``); the word "md5" in page text does not. Transport
    settings such as HSTS are reported by the TLS module, not here.
    """
    started = time.monotonic()
    body = meta.get("body_head") or ""
    patterns = [
        (r"CryptoJS\.(MD5|SHA1|RC4|DES|TripleDES)\s*\(", "{0} through CryptoJS"),
        (r"createCipheriv\(\s*['\"](des|rc4|bf|aes-\d+-ecb)", "{0} cipher in Node crypto"),
        (r"mode\s*:\s*CryptoJS\.mode\.ECB", "ECB mode"),
        (r"\b(?:key|iv|secret|salt)\s*[:=]\s*['\"][a-fA-F0-9]{32,}['\"]", "a hard-coded key or IV"),
    ]
    issues = []
    for pattern, label in patterns:
        m = re.search(pattern, body, re.IGNORECASE)
        if m:
            issues.append(label.format(m.group(1).upper() if m.groups() else ""))
    duration = int((time.monotonic() - started) * 1000)
    if issues:
        return Check(
            id="crypto_weaknesses",
            title="Weak cryptography in page code",
            status="warn",
            severity="medium",
            summary="The page's code uses " + ", ".join(issues) + ".",
            evidence={"issues": issues},
            recommendation="Use AES-GCM or ChaCha20-Poly1305 through Web Crypto, never ship keys to the browser, and drop MD5, SHA-1, DES, RC4 and ECB.",
            duration_ms=duration,
            module="crypto_weaknesses",
        )
    return Check(
        id="crypto_weaknesses",
        title="Weak cryptography in page code",
        status="pass",
        severity="info",
        summary="No weak cryptography found in the page's code.",
        evidence={"issues": []},
        recommendation="Audit server-side cryptography separately.",
        duration_ms=duration,
        module="crypto_weaknesses",
    )


class _ReportingModules(list):
    """A module list that reports each module as the dispatcher reaches it.

    Modules are dispatched with ``if "id" in requested:`` one after another, so
    the first membership test for a module marks the moment it starts.
    """

    def __init__(self, items, callback):
        super().__init__(items)
        self._callback = callback
        self._seen: set[str] = set()

    def __contains__(self, item):
        found = super().__contains__(item)
        if found and item not in self._seen:
            self._seen.add(item)
            try:
                self._callback(item)
            except Exception:  # progress reporting must never break a scan
                pass
        return found


def run_verification(
    target_url: str,
    *,
    path: str = "/",
    probe_path: str | None = None,
    authorized: bool = False,
    authorization_reference: str = "",
    enable_lab_proof: bool = False,
    lab_session_paths: list[str] | None = None,
    scope: str = "configured",
    profile: str = "full",
    modules: list[str] | None = None,
    # Authentication parameters
    auth_cookies: dict[str, str] | None = None,
    auth_headers: dict[str, str] | None = None,
    auth_basic: tuple[str, str] | None = None,
    auth_bearer: str | None = None,
    on_module: Callable[[str], None] | None = None,
) -> dict[str, Any]:
    """``on_module`` (optional) is called with each module id as it starts."""
    if not authorized:
        raise ValueError("authorization attestation is required")
    path = validate_path(path)
    probe_path = validate_path(probe_path or path)
    profile_key = (profile or "full").strip().lower()
    if profile_key not in PROFILES:
        raise ValueError("unknown profile")
    known_modules = {module["id"] for module in MODULE_CATALOG}
    raw_modules = modules if modules is not None else modules_for_profile(profile_key)
    requested = list(
        dict.fromkeys(str(module).strip().lower() for module in raw_modules if str(module).strip())
    )
    if modules is not None and not requested:
        raise ValueError("at least one module is required")
    unknown = sorted(set(requested) - known_modules)
    if unknown:
        raise ValueError(f"unknown module(s): {', '.join(unknown)}")
    if enable_lab_proof and "php2shell" not in requested:
        requested.append("php2shell")
    target = parse_target(target_url, scope)
    reference = (authorization_reference or "").strip()
    if not target.is_loopback and len(reference) < 3:
        raise ValueError(
            "authorization_reference is required for non-loopback targets"
        )
    # Apply authentication to target
    if auth_cookies:
        target.auth_cookies = auth_cookies
    if auth_headers:
        target.auth_headers = auth_headers
    if auth_basic:
        target.auth_basic = auth_basic
    if auth_bearer:
        target.auth_bearer = auth_bearer
    with pinned_dns(target), scan_budget():
        return _run_scan(
            target,
            path=path,
            probe_path=probe_path,
            profile=profile_key,
            requested=requested,
            enable_lab_proof=enable_lab_proof,
            lab_session_paths=lab_session_paths,
            on_module=on_module,
        )


def known_vulns_unavailable(exc: BaseException) -> Check:
    """The inventory check reported when the known_vulns module could not run."""
    try:
        from scanner.vulns.matching import catalogue_status

        catalogue = catalogue_status()
    except Exception:  # noqa: BLE001 - the catalogue itself may be what failed
        catalogue = {"synced_at": None, "stale": True}
    return Check(
        id="software_inventory",
        title="Software inventory",
        status="unknown",
        severity="info",
        summary=f"Known-vulnerability matching could not run ({type(exc).__name__}).",
        evidence={"detections": [], "catalogue": catalogue},
        recommendation="Retry the scan.",
        module="known_vulns",
    )


def _known_vulns_checks(target: Target, meta: dict[str, Any], *, probe_gateways: bool) -> list[Check]:
    """Run the known_vulns module; a catalogue failure degrades to an unknown inventory check."""
    try:
        from scanner.vulns import matching  # needs Django models: import only when the module runs

        return matching.check_known_vulns(target, meta, probe_gateways=probe_gateways)
    except Exception as exc:  # noqa: BLE001 - one module must not abort the scan
        logging.getLogger(__name__).exception("known_vulns module failed")
        return [known_vulns_unavailable(exc)]


def _run_scan(
    target: Target,
    *,
    path: str,
    probe_path: str,
    profile: str,
    requested: list[str],
    enable_lab_proof: bool,
    lab_session_paths: list[str] | None,
    on_module: Callable[[str], None] | None = None,
) -> dict[str, Any]:
    run_id = secrets.token_hex(10)
    started = utc_now()
    checks: list[Check] = []

    checks.append(
        Check(
            id="scope",
            title="Scope and authorization",
            status="pass",
            severity="info",
            summary="Target resolved inside the configured scope.",
            evidence={
                "target": target.original,
                "resolved_ips": target.ips,
                "scope": target.scope,
                "allowed_cidrs": [str(network) for network in allowed_networks(target.scope)],
                "loopback": target.is_loopback,
            },
            recommendation="Keep the allowlist narrow and record authorization for every target.",
        )
    )

    reachability, meta = check_reachability(target, path)
    checks.append(reachability)
    if reachability.status == "pass":
        restricted = _restricted_reason(
            meta.get("status"), meta.get("headers"), meta.get("body_head") or ""
        )
        moved_to = _redirect_elsewhere(target, meta)
        if moved_to and not restricted:
            # The address only forwards visitors (e.g. apex -> www). Its own
            # headers say nothing about the site people actually see.
            restricted = f"redirects to {moved_to}"
            checks.append(
                Check(
                    id="redirect_elsewhere",
                    title="Address forwards to another host",
                    status="info",
                    severity="info",
                    summary=(
                        f"This address forwards visitors to {moved_to}. Transport, DNS and email checks below are "
                        f"for this address; scan {moved_to} to assess the site's pages and headers."
                    ),
                    evidence={"url": meta.get("url", ""), "status": meta.get("status"), "location": moved_to},
                    recommendation=f"Run the assessment on {moved_to}.",
                )
            )
        elif restricted:
            checks.append(
                Check(
                    id="access_control",
                    title="Access control or challenge response",
                    status="unknown",
                    severity="info",
                    summary=(
                        f"The target returned an access-control or challenge response ({restricted}). "
                        "Content-based checks were skipped to avoid false findings."
                    ),
                    evidence={
                        "url": meta.get("url", ""),
                        "status": meta.get("status"),
                        "reason": restricted,
                    },
                    recommendation=(
                        "Confirm the target is reachable without a WAF challenge, "
                        "authentication gate, or rate limit, then rerun the scan."
                    ),
                )
            )
        if on_module is not None:
            requested = _ReportingModules(requested, on_module)
        if "tls" in requested:
            checks.append(check_tls(target, meta))
            # HSTS is a response header, so a challenge page can't be judged for it.
            if not restricted or restricted.startswith("redirects to"):
                checks.append(check_hsts(target, meta))
            checks.append(check_tls_certificate(target))
            checks.append(check_tls_protocols(target))
        if not restricted and "headers" in requested:
            checks.append(check_security_headers(target, meta))
        if not restricted and "cookies" in requested:
            checks.append(check_cookies(target, meta))
        if not restricted and "cors" in requested:
            checks.append(check_cors(target, path))
        if not restricted and "methods" in requested:
            checks.append(check_http_methods(target, path))
        if not restricted and "disclosure" in requested:
            checks.append(check_server_disclosure(target, meta))
        if not restricted and "listing" in requested:
            checks.append(check_directory_listing(target, meta))
        if not restricted and "exposure" in requested:
            checks.append(check_exposed_files(target))
        if not restricted and "securitytxt" in requested:
            checks.append(check_security_txt(target))
        if not restricted and "robots" in requested:
            checks.append(check_robots_txt(target))
        if not restricted and "api_discovery" in requested:
            checks.append(check_api_discovery(target))
        if not restricted and "cookies_deep" in requested:
            checks.append(check_cookies_deep(target, meta))
        if not restricted and "cors_deep" in requested:
            checks.append(check_cors_deep(target, path))
        if not restricted and "methods_deep" in requested:
            checks.append(check_http_methods_deep(target, path))
        if not restricted and "csp_deep" in requested:
            checks.append(check_csp_deep(target, meta))
        if not restricted and "clickjacking" in requested:
            checks.append(check_clickjacking(target, meta))
        if not restricted and "mixed_content" in requested:
            checks.append(check_mixed_content(target, meta))
        if not restricted and "subresource" in requested:
            checks.append(check_subresource_integrity(target, meta))
        if not restricted and "infoleak" in requested:
            checks.append(check_info_leak(target, meta))
        if not restricted and "tech_fingerprint" in requested:
            checks.append(check_tech_fingerprint(target, meta))
        if not restricted and "cache_headers" in requested:
            checks.append(check_cache_control(target, meta))
        if not restricted and "redirects" in requested:
            checks.append(check_redirect_chain(target, path))
        if "hsts_preload" in requested and (not restricted or restricted.startswith("redirects to")):
            checks.append(check_hsts_preload(target, meta))
        if not restricted and "cdn_waf" in requested:
            checks.append(check_cdn_waf(target, meta))
        if not restricted and "js_deps" in requested:
            checks.append(check_js_dependencies(target, meta))
        if not restricted and "known_vulns" in requested:
            checks.extend(_known_vulns_checks(target, meta, probe_gateways="port_scan" in requested))
        if "email_auth" in requested:
            checks.append(check_email_authentication(target))
        # Network scanning modules
        if not restricted and "port_scan" in requested:
            checks.append(check_port_scan(target))
        if not restricted and "service_detection" in requested:
            checks.append(check_service_version(target))
            checks.append(check_service_tls(target))
            checks.append(check_service_http_title(target))
        if not restricted and "os_fingerprint" in requested:
            checks.append(check_os_fingerprint_tcp(target))
        if not restricted and "dns_enumeration" in requested:
            checks.append(check_dns_records(target))
            checks.append(check_dns_zone_transfer(target))
            checks.append(check_dns_subdomains(target))
        # Active exploit modules
        if not restricted and "active_exploits" in requested:
            checks.append(check_exploit_template_run(target, enable_lab_proof))
        if not restricted and "web_vulns" in requested:
            checks.append(check_sqli_basic(target, path))
            checks.append(check_xss_reflected(target, path))
            checks.append(check_path_traversal(target, path))
            checks.append(check_ssrf_basic(target, path))
            checks.append(check_rce_basic(target, path))
        if not restricted and "secrets_exposure" in requested:
            checks.append(check_secrets_exposure(target))
        if not restricted and "insecure_auth_patterns" in requested:
            checks.append(check_insecure_auth_patterns(target, meta))
        if not restricted and "prototype_pollution" in requested:
            checks.append(check_prototype_pollution(target))
        if not restricted and "dom_clobbering" in requested:
            checks.append(check_dom_clobbering(target, meta))
        if not restricted and "jwt_issues" in requested:
            checks.append(check_jwt_issues(target, meta))
        if not restricted and "ai_feature_risks" in requested:
            checks.append(check_ai_feature_risks(target, meta))
        if not restricted and "supply_chain_risks" in requested:
            checks.append(check_supply_chain_risks(target))
        if not restricted and "client_side_validation" in requested:
            checks.append(check_client_side_validation(target, meta))
        if not restricted and "crypto_weaknesses" in requested:
            checks.append(check_crypto_weaknesses(target, meta))
        if not restricted and "php2shell" in requested:
            checks.append(check_version(target, meta))
            checks.append(check_deployment(target, meta))
            checks.append(check_session_exposure(target, meta))
            if enable_lab_proof and target.is_loopback:
                upload_check, _ = check_upload_progress(target, probe_path)
                checks.append(upload_check)
                checks.append(check_session_id_injection(target, probe_path))
                session_paths = lab_session_paths or ["/tmp/vv-sessions", "/tmp/sessions", "/tmp"]
                checks.append(lab_proof(target, session_paths))
            else:
                checks.append(
                    Check(
                        id="active_probes",
                        title="Active PHP session probes",
                        status="info",
                        severity="info",
                        summary=(
                            "Active session and upload probes were not run against this "
                            "target; customer scans remain observational."
                        ),
                        evidence={"enabled": False, "lab_only": True},
                        recommendation="Run active probes only in the bundled loopback lab.",
                    )
                )
                checks.append(
                    Check(
                        id="lab_chain_a",
                        title="Controlled lab proof (session injection + LFI)",
                        status="info",
                        severity="info",
                        summary="Skipped: the controlled lab proof was not enabled.",
                        evidence={"reason": "opt-in loopback lab only"},
                        recommendation="Enable it only for the bundled loopback lab.",
                    )
                )
    else:
        checks.append(
            Check(
                id="scan_modules",
                title="Selected scan modules",
                status="unknown",
                severity="info",
                summary="Selected modules were skipped because the target was unreachable.",
                evidence={"modules": requested},
                recommendation="Fix connectivity and rerun the scan.",
            )
        )
        restricted = True
        if not restricted and "hsts_preload" in requested:
            checks.append(check_hsts_preload(target, meta))
        if not restricted and "cdn_waf" in requested:
            checks.append(check_cdn_waf(target, meta))
        if "email_auth" in requested:
            checks.append(check_email_authentication(target))
        if "php2shell" in requested:
            checks.append(check_version(target, meta))
            checks.append(check_deployment(target, meta))
            checks.append(check_session_exposure(target, meta))
            if enable_lab_proof and target.is_loopback:
                upload_check, _ = check_upload_progress(target, probe_path)
                checks.append(upload_check)
                checks.append(check_session_id_injection(target, probe_path))
                session_paths = lab_session_paths or ["/tmp/vv-sessions", "/tmp/sessions", "/tmp"]
                checks.append(lab_proof(target, session_paths))
            else:
                checks.append(
                    Check(
                        id="active_probes",
                        title="Active PHP session probes",
                        status="info",
                        severity="info",
                        summary=(
                            "Active session and upload probes were not run against this "
                            "target; customer scans remain observational."
                        ),
                        evidence={"enabled": False, "lab_only": True},
                        recommendation="Run active probes only in the bundled loopback lab.",
                    )
                )
                checks.append(
                    Check(
                        id="lab_chain_a",
                        title="Controlled lab proof (session injection + LFI)",
                        status="info",
                        severity="info",
                        summary="Skipped: the controlled lab proof was not enabled.",
                        evidence={"reason": "opt-in loopback lab only"},
                        recommendation="Enable it only for the bundled loopback lab.",
                    )
                )
            restricted = True
        else:
            checks.append(
                Check(
                    id="scan_modules",
                    title="Selected scan modules",
                    status="unknown",
                    severity="info",
                    summary="Selected modules were skipped because the target was unreachable.",
                    evidence={"modules": requested},
                    recommendation="Fix connectivity and rerun the scan.",
                )
            )

    for check in checks:
        check.module = check_module(check.id, check.module or "core")
    summary = summarize(checks, target, meta, requested)
    return sanitize_report(
        {
            "id": run_id,
            "schema_version": REPORT_SCHEMA_VERSION,
            "created_at": started,
            "finished_at": utc_now(),
            "target": target.original,
            "path": path,
            "probe_path": probe_path,
            "profile": profile,
            "modules": requested,
            "authorized": True,
            "summary": summary,
            "checks": [check.as_dict() for check in checks],
            "meta": meta,
        }
    )
