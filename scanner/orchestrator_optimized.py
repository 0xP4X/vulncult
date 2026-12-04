from __future__ import annotations

import asyncio
import logging
import secrets
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from django.conf import settings
from django.db import close_old_connections, connections

from scanner.async_verifier import (
    async_request_once,
    async_request_batch,
    async_scan_budget,
    get_async_client,
    close_async_client,
    AsyncCheckExecutor,
    SmartScanScheduler,
    adaptive_timeout,
    circuit_breaker,
    CircuitOpenError,
)
from scanner.cache_manager import invalidate_target_cache, get_cache_stats
from scanner.performance import track_scan, get_performance_stats
from scanner.verifier_optimized import (
    Target,
    Check,
    ScopeError,
    summarize,
    sanitize_report,
    utc_now,
    parse_target,
    pinned_dns,
    scan_budget,
    check_reachability,
    _restricted_reason,
    execute_batch_checks,
    check_tls_certificate_cached,
    check_tls_protocols_cached,
    check_directory_listing_cached,
    check_exposed_files_cached,
    check_security_txt_cached,
    check_robots_txt_cached,
    check_api_discovery_cached,
    check_cdn_waf_cached,
    check_tech_fingerprint_cached,
    MODULE_CHECK_IDS,
    PROFILES,
    modules_for_profile,
)
# Checks that have no cached variant live in the base verifier.
from verifier import (
    MODULE_CATALOG,
    _known_vulns_checks,
    known_vulns_unavailable,
    check_module,
    check_api_discovery,
    check_cache_control,
    check_cdn_waf,
    check_clickjacking,
    check_cookies,
    check_cookies_deep,
    check_cors,
    check_cors_deep,
    check_csp_deep,
    check_directory_listing,
    check_email_authentication,
    check_exposed_files,
    check_hsts,
    check_hsts_preload,
    check_http_methods,
    check_http_methods_deep,
    check_info_leak,
    check_js_dependencies,
    check_mixed_content,
    check_redirect_chain,
    check_robots_txt,
    check_security_headers,
    check_security_txt,
    check_server_disclosure,
    check_subresource_integrity,
    check_tech_fingerprint,
    check_tls,
    check_tls_certificate,
    check_tls_protocols,
)

logger = logging.getLogger(__name__)


def check_known_vulns(target: Target, meta: dict[str, Any], *, probe_gateways: bool = False) -> list[Check]:
    """known_vulns module (several checks); failures degrade to an unknown inventory check."""
    return _known_vulns_checks(target, meta, probe_gateways=probe_gateways)


def _known_vulns_in_worker(target: Target, meta: dict[str, Any], probe_gateways: bool) -> list[Check]:
    """Run known_vulns on a pool thread with fresh DB connections.

    Pool threads are reused and Django only refreshes connections on request
    signals, so drop stale ones before the work and close ours after it.
    """
    close_old_connections()
    try:
        return check_known_vulns(target, meta, probe_gateways=probe_gateways)
    finally:
        close_old_connections()
        connections.close_all()


@dataclass
class OptimizedScanResult:
    """Result of an optimized scan."""
    report: dict[str, Any]
    metrics: dict[str, Any]
    cache_stats: dict[str, Any]


async def run_verification_async(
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
    auth_cookies: dict[str, str] | None = None,
    auth_headers: dict[str, str] | None = None,
    auth_basic: tuple[str, str] | None = None,
    auth_bearer: str | None = None,
) -> OptimizedScanResult:
    """
    Optimized async verification with caching, parallel execution, and performance tracking.
    """
    if not authorized:
        raise ValueError("authorization attestation is required")

    from scanner.verifier_optimized import validate_path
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

    scan_id = secrets.token_hex(10)

    # Track scan performance
    with track_scan(scan_id, target_url) as metrics:
        target = parse_target(target_url, scope)
        reference = (authorization_reference or "").strip()
        if not target.is_loopback and len(reference) < 3:
            raise ValueError(
                "authorization_reference is required for non-loopback targets"
            )

        # Run scan with pinned DNS and budget
        with pinned_dns(target), scan_budget():
            report = await _run_scan_async(
                target=target,
                path=path,
                probe_path=probe_path,
                profile=profile_key,
                requested=requested,
                enable_lab_proof=enable_lab_proof,
                lab_session_paths=lab_session_paths,
                scan_id=scan_id,
                metrics=metrics,
            )

    cache_stats = get_cache_stats()

    return OptimizedScanResult(
        report=report,
        metrics=metrics.to_dict(),
        cache_stats=cache_stats,
    )


async def _run_scan_async(
    target: Target,
    *,
    path: str,
    probe_path: str,
    profile: str,
    requested: list[str],
    enable_lab_proof: bool,
    lab_session_paths: list[str] | None,
    scan_id: str,
    metrics,
) -> dict[str, Any]:
    """Internal async scan execution."""
    started = utc_now()
    checks: list[Check] = []

    # Scope check (always first)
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

    # Reachability check (blocking, must complete first)
    reachability, meta = await _async_check_reachability(target, path)
    metrics.reachability_ms = reachability.duration_ms
    checks.append(reachability)

    if reachability.status != "pass":
        # Target unreachable - add placeholder checks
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
        if "php2shell" in requested:
            checks.append(
                Check(
                    id="version",
                    title=" / ".join(vulnerability_cve_ids("php2shell")) + " version exposure",
                    status="unknown",
                    severity="info",
                    summary="Skipped because the target was unreachable.",
                    evidence={},
                    recommendation="Fix connectivity first.",
                )
            )

        # Assign modules
        for check in checks:
            check.module = check_module(check.id, check.module or "core")
        summary = summarize(checks, target, meta, requested)
        return sanitize_report({
            "id": scan_id,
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
        })

    # Check for access control / challenge responses
    restricted = _restricted_reason(
        meta.get("status"), meta.get("headers"), meta.get("body_head") or ""
    )
    if restricted:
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

    # Execute batch checks in parallel
    batch_checks = await _execute_batch_checks_async(
        target=target,
        meta=meta,
        requested=requested,
        path=path,
        restricted=restricted,
        metrics=metrics,
    )
    checks.extend(batch_checks)

    # PHP2Shell checks (sequential due to dependencies)
    if "php2shell" in requested:
        php_checks = await _execute_php_checks_async(
            target=target,
            meta=meta,
            probe_path=probe_path,
            enable_lab_proof=enable_lab_proof,
            lab_session_paths=lab_session_paths,
            restricted=restricted,
            metrics=metrics,
        )
        checks.extend(php_checks)

    # Assign modules
    for check in checks:
        check.module = check_module(check.id, check.module or "core")

    metrics.checks_run = len(checks)
    metrics.checks_passed = sum(1 for c in checks if c.status == "pass")
    metrics.checks_failed = sum(1 for c in checks if c.status in {"fail", "confirmed"})
    metrics.checks_unknown = sum(1 for c in checks if c.status == "unknown")

    summary = summarize(checks, target, meta, requested)
    return sanitize_report({
        "id": scan_id,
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
    })


async def _async_check_reachability(target: Target, path: str) -> tuple[Check, dict[str, Any]]:
    """Async version of check_reachability."""
    requested_url = target.base_url + path
    url = requested_url

    response = await async_request_once(
        "GET", url, timeout=adaptive_timeout.get_timeout_sync(target.base_url), verify_tls=target.verify_tls
    )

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
        destination = _https_redirect({
            "status": response["status"],
            "headers": response["headers"],
            "url": url,
        })
        if destination and _upgrade_target_to_https(target, destination, path):
            original = (
                target.scheme,
                target.port,
                target.base_url,
                target.verify_tls,
                target.tls_verification_error,
            )
            upgraded_url = target.base_url + path
            upgraded_response = await async_request_once(
                "GET", upgraded_url, timeout=adaptive_timeout.get_timeout_sync(target.base_url), verify_tls=target.verify_tls
            )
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

    # Extract PHP version and SAPI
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


async def _execute_batch_checks_async(
    target: Target,
    meta: dict[str, Any],
    requested: list[str],
    path: str,
    restricted: str | None,
    metrics,
) -> list[Check]:
    """Execute batch checks asynchronously with parallel groups."""
    checks: list[Check] = []

    if restricted:
        # Skip content-based checks
        pass
    else:
        # Parallel group 1: Header-based checks
        header_check_tasks = []
        header_checks = {
            "headers": lambda: check_security_headers(target, meta),
            "cookies": lambda: check_cookies(target, meta),
            "disclosure": lambda: check_server_disclosure(target, meta),
            "tech_fingerprint": lambda: check_tech_fingerprint_cached(target, meta),
            "cdn_waf": lambda: check_cdn_waf_cached(target, meta),
            "js_deps": lambda: check_js_dependencies(target, meta),
            "cache_headers": lambda: check_cache_control(target, meta),
            "mixed_content": lambda: check_mixed_content(target, meta),
            "csp_deep": lambda: check_csp_deep(target, meta),
            "clickjacking": lambda: check_clickjacking(target, meta),
            "subresource": lambda: check_subresource_integrity(target, meta),
            "infoleak": lambda: check_info_leak(target, meta),
            "cookies_deep": lambda: check_cookies_deep(target, meta),
        }

        for name, fn in header_checks.items():
            if name in requested:
                header_check_tasks.append((name, fn))

        if header_check_tasks:
            metrics.parallel_batches += 1
            # Execute in parallel using thread pool (since these are sync functions)
            import concurrent.futures
            with concurrent.futures.ThreadPoolExecutor(max_workers=8) as executor:
                futures = {executor.submit(fn): name for name, fn in header_check_tasks}
                for future in concurrent.futures.as_completed(futures):
                    try:
                        check = future.result()
                        checks.append(check)
                        metrics.checks_run += 1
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

        # Parallel group 2: Network-based checks
        network_check_tasks = []
        network_checks = {
            "cors": lambda: check_cors(target, path),
            "methods": lambda: check_http_methods(target, path),
            "listing": lambda: check_directory_listing_cached(target, meta),
            "exposure": lambda: check_exposed_files_cached(target),
            "securitytxt": lambda: check_security_txt_cached(target),
            "robots": lambda: check_robots_txt_cached(target),
            "api_discovery": lambda: check_api_discovery_cached(target),
            "redirects": lambda: check_redirect_chain(target, path),
            "methods_deep": lambda: check_http_methods_deep(target, path),
            "cors_deep": lambda: check_cors_deep(target, path),
        }

        for name, fn in network_checks.items():
            if name in requested:
                network_check_tasks.append((name, fn))

        if network_check_tasks:
            metrics.parallel_batches += 1
            with concurrent.futures.ThreadPoolExecutor(max_workers=8) as executor:
                futures = {executor.submit(fn): name for name, fn in network_check_tasks}
                for future in concurrent.futures.as_completed(futures):
                    try:
                        check = future.result()
                        checks.append(check)
                        metrics.checks_run += 1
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

        # Known vulnerabilities: several checks, and catalogue queries must run off the event loop.
        if "known_vulns" in requested:
            from asgiref.sync import sync_to_async

            try:
                # Not thread_sensitive: the shared thread would serialise concurrent scans
                # behind the gateway probe and keep a DB connection Django never refreshes.
                known = await sync_to_async(_known_vulns_in_worker, thread_sensitive=False)(
                    target, meta, "port_scan" in requested
                )
            except Exception as e:  # noqa: BLE001
                logger.exception(f"known_vulns failed: {e}")
                known = [known_vulns_unavailable(e)]
            checks.extend(known)
            metrics.checks_run += len(known)

    # TLS checks (sequential due to shared connections)
    tls_tasks = []
    if "tls" in requested:
        tls_tasks.append(("tls", lambda: check_tls(target, meta)))
    if "hsts" in requested:
        tls_tasks.append(("hsts", lambda: check_hsts(target, meta)))
    if "tls_certificate" in requested:
        tls_tasks.append(("tls_certificate", lambda: check_tls_certificate_cached(target)))
    if "tls_protocols" in requested:
        tls_tasks.append(("tls_protocols", lambda: check_tls_protocols_cached(target)))
    if "hsts_preload" in requested:
        tls_tasks.append(("hsts_preload", lambda: check_hsts_preload(target, meta)))

    if tls_tasks:
        metrics.sequential_checks += len(tls_tasks)
        for name, fn in tls_tasks:
            try:
                check = fn()
                checks.append(check)
                metrics.checks_run += 1
            except Exception as e:
                logger.exception(f"TLS check {name} failed: {e}")
                checks.append(Check(
                    id=name,
                    title=name.replace("_", " ").title(),
                    status="unknown",
                    severity="info",
                    summary=f"Check failed: {e}",
                    evidence={},
                    recommendation="Retry the scan.",
                ))

    # Email auth (independent)
    if "email_auth" in requested:
        try:
            checks.append(check_email_authentication(target))
            metrics.checks_run += 1
        except Exception as e:
            logger.exception(f"Email auth check failed: {e}")
            checks.append(Check(
                id="email_auth",
                title="Email authentication",
                status="unknown",
                severity="info",
                summary=f"Check failed: {e}",
                evidence={},
                recommendation="Retry the scan.",
            ))

    return checks


async def _execute_php_checks_async(
    target: Target,
    meta: dict[str, Any],
    probe_path: str,
    enable_lab_proof: bool,
    lab_session_paths: list[str] | None,
    restricted: str | None,
    metrics,
) -> list[Check]:
    """Execute PHP2Shell checks."""
    from scanner.verifier_optimized import (
        check_version,
        check_deployment,
        check_session_exposure,
        check_upload_progress,
        check_session_id_injection,
        lab_proof,
    )

    checks: list[Check] = []

    # Version check (required for deployment and session_exposure)
    try:
        checks.append(check_version(target, meta))
        metrics.checks_run += 1
    except Exception as e:
        logger.exception(f"Version check failed: {e}")
        checks.append(Check(
            id="version",
            title="PHP version exposure",
            status="unknown",
            severity="info",
            summary=f"Check failed: {e}",
            evidence={},
            recommendation="Retry the scan.",
        ))

    # Deployment and session exposure
    for check_id, fn in [
        ("deployment", lambda: check_deployment(target, meta)),
        ("session_exposure", lambda: check_session_exposure(target, meta)),
    ]:
        try:
            checks.append(fn())
            metrics.checks_run += 1
        except Exception as e:
            logger.exception(f"Check {check_id} failed: {e}")
            checks.append(Check(
                id=check_id,
                title=check_id.replace("_", " ").title(),
                status="unknown",
                severity="info",
                summary=f"Check failed: {e}",
                evidence={},
                recommendation="Retry the scan.",
            ))

    # Lab proof checks (only for loopback)
    if enable_lab_proof and target.is_loopback and not restricted:
        try:
            upload_check, _ = check_upload_progress(target, probe_path)
            checks.append(upload_check)
            metrics.checks_run += 1
        except Exception as e:
            logger.exception(f"Upload progress check failed: {e}")
            checks.append(Check(
                id="upload_progress",
                title="session.upload_progress exposure",
                status="unknown",
                severity="info",
                summary=f"Check failed: {e}",
                evidence={},
                recommendation="Retry the scan.",
            ))

        try:
            checks.append(check_session_id_injection(target, probe_path))
            metrics.checks_run += 1
        except Exception as e:
            logger.exception(f"Session ID injection check failed: {e}")
            checks.append(Check(
                id="session_id_injection",
                title="Session ID injection via POST body",
                status="unknown",
                severity="info",
                summary=f"Check failed: {e}",
                evidence={},
                recommendation="Retry the scan.",
            ))

        try:
            session_paths = lab_session_paths or ["/tmp/vv-sessions", "/tmp/sessions", "/tmp"]
            checks.append(lab_proof(target, session_paths))
            metrics.checks_run += 1
        except Exception as e:
            logger.exception(f"Lab proof check failed: {e}")
            checks.append(Check(
                id="lab_chain_a",
                title="Controlled lab proof (session injection + LFI)",
                status="unknown",
                severity="info",
                summary=f"Check failed: {e}",
                evidence={},
                recommendation="Retry the scan.",
            ))
    else:
        # Add informational checks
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

    return checks


# Import missing functions
from scanner.verifier_optimized import (
    allowed_networks,
    vulnerability_cve_ids,
    _upgrade_target_to_https,
    _https_redirect,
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
    check_cache_control,
    check_js_dependencies,
    check_email_authentication,
    extract_php_version,
    infer_sapi,
    lab_proof,
    REPORT_SCHEMA_VERSION,
)


# Sync wrapper for backward compatibility
def run_verification_optimized(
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
    auth_cookies: dict[str, str] | None = None,
    auth_headers: dict[str, str] | None = None,
    auth_basic: tuple[str, str] | None = None,
    auth_bearer: str | None = None,
) -> dict[str, Any]:
    """
    Synchronous wrapper for the optimized async verification.
    """
    try:
        loop = asyncio.get_event_loop()
    except RuntimeError:
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)

    result = loop.run_until_complete(
        run_verification_async(
            target_url=target_url,
            path=path,
            probe_path=probe_path,
            authorized=authorized,
            authorization_reference=authorization_reference,
            enable_lab_proof=enable_lab_proof,
            lab_session_paths=lab_session_paths,
            scope=scope,
            profile=profile,
            modules=modules,
            auth_cookies=auth_cookies,
            auth_headers=auth_headers,
            auth_basic=auth_basic,
            auth_bearer=auth_bearer,
        )
    )

    return result.report


__all__ = [
    "run_verification_async",
    "run_verification_optimized",
    "OptimizedScanResult",
]