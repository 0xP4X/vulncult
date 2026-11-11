from __future__ import annotations

import logging
import threading
import time
from collections import defaultdict, deque
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Any, Callable
from functools import wraps

logger = logging.getLogger(__name__)

# Metrics storage
_metrics_lock = threading.Lock()
_request_latencies: dict[str, deque] = defaultdict(lambda: deque(maxlen=1000))
_check_durations: dict[str, deque] = defaultdict(lambda: deque(maxlen=1000))
_scan_durations: deque = deque(maxlen=100)
_error_counts: dict[str, int] = defaultdict(int)
_cache_hits: int = 0
_cache_misses: int = 0


@dataclass
class ScanMetrics:
    """Metrics for a single scan."""
    scan_id: str
    target: str
    started: float = field(default_factory=time.monotonic)
    checks_run: int = 0
    checks_passed: int = 0
    checks_failed: int = 0
    checks_unknown: int = 0
    total_duration_ms: int = 0
    reachability_ms: int = 0
    dns_ms: int = 0
    tls_ms: int = 0
    cache_hits: int = 0
    cache_misses: int = 0
    parallel_batches: int = 0
    sequential_checks: int = 0

    def finish(self) -> None:
        self.total_duration_ms = int((time.monotonic() - self.started) * 1000)

    def to_dict(self) -> dict[str, Any]:
        return {
            "scan_id": self.scan_id,
            "target": self.target,
            "duration_ms": self.total_duration_ms,
            "checks_run": self.checks_run,
            "checks_passed": self.checks_passed,
            "checks_failed": self.checks_failed,
            "checks_unknown": self.checks_unknown,
            "reachability_ms": self.reachability_ms,
            "dns_ms": self.dns_ms,
            "tls_ms": self.tls_ms,
            "cache_hits": self.cache_hits,
            "cache_misses": self.cache_misses,
            "parallel_batches": self.parallel_batches,
            "sequential_checks": self.sequential_checks,
        }


_current_scan: ScanMetrics | None = None


@contextmanager
def track_scan(scan_id: str, target: str):
    """Context manager to track scan metrics."""
    global _current_scan
    metrics = ScanMetrics(scan_id=scan_id, target=target)
    _current_scan = metrics
    try:
        yield metrics
    finally:
        metrics.finish()
        _record_scan_metrics(metrics)
        _current_scan = None


def _record_scan_metrics(metrics: ScanMetrics) -> None:
    """Record scan metrics to global storage."""
    with _metrics_lock:
        _scan_durations.append(metrics.total_duration_ms)
        logger.info(
            "Scan completed",
            extra={
                "scan_id": metrics.scan_id,
                "target": metrics.target,
                "duration_ms": metrics.total_duration_ms,
                "checks_run": metrics.checks_run,
                "cache_hit_rate": metrics.cache_hits / max(1, metrics.cache_hits + metrics.cache_misses),
            },
        )


def record_check_duration(check_id: str, duration_ms: int) -> None:
    """Record check execution duration."""
    with _metrics_lock:
        _check_durations[check_id].append(duration_ms)


def record_request_latency(endpoint: str, latency_ms: int) -> None:
    """Record API request latency."""
    with _metrics_lock:
        _request_latencies[endpoint].append(latency_ms)


def record_cache_hit() -> None:
    """Record cache hit."""
    global _cache_hits
    with _metrics_lock:
        _cache_hits += 1


def record_cache_miss() -> None:
    """Record cache miss."""
    global _cache_misses
    with _metrics_lock:
        _cache_misses += 1


def record_error(error_type: str) -> None:
    """Record error occurrence."""
    with _metrics_lock:
        _error_counts[error_type] += 1


def get_performance_stats() -> dict[str, Any]:
    """Get aggregated performance statistics."""
    with _metrics_lock:
        # Calculate percentiles for scan durations
        scan_durations = sorted(_scan_durations)
        check_stats = {}
        for check_id, durations in _check_durations.items():
            if durations:
                sorted_d = sorted(durations)
                check_stats[check_id] = {
                    "count": len(sorted_d),
                    "avg_ms": sum(sorted_d) / len(sorted_d),
                    "p50_ms": sorted_d[len(sorted_d) // 2],
                    "p95_ms": sorted_d[int(len(sorted_d) * 0.95)],
                    "p99_ms": sorted_d[int(len(sorted_d) * 0.99)],
                }

        request_stats = {}
        for endpoint, latencies in _request_latencies.items():
            if latencies:
                sorted_l = sorted(latencies)
                request_stats[endpoint] = {
                    "count": len(sorted_l),
                    "avg_ms": sum(sorted_l) / len(sorted_l),
                    "p50_ms": sorted_l[len(sorted_l) // 2],
                    "p95_ms": sorted_l[int(len(sorted_l) * 0.95)],
                }

        total_cache = _cache_hits + _cache_misses
        cache_hit_rate = _cache_hits / total_cache if total_cache > 0 else 0

        return {
            "scans": {
                "total": len(scan_durations),
                "avg_ms": sum(scan_durations) / len(scan_durations) if scan_durations else 0,
                "p50_ms": scan_durations[len(scan_durations) // 2] if scan_durations else 0,
                "p95_ms": scan_durations[int(len(scan_durations) * 0.95)] if scan_durations else 0,
                "p99_ms": scan_durations[int(len(scan_durations) * 0.99)] if scan_durations else 0,
            },
            "checks": check_stats,
            "requests": request_stats,
            "cache": {
                "hits": _cache_hits,
                "misses": _cache_misses,
                "hit_rate": cache_hit_rate,
            },
            "errors": dict(_error_counts),
        }


def reset_performance_stats() -> None:
    """Reset all performance statistics."""
    with _metrics_lock:
        _request_latencies.clear()
        _check_durations.clear()
        _scan_durations.clear()
        _error_counts.clear()
        global _cache_hits, _cache_misses
        _cache_hits = 0
        _cache_misses = 0


# Decorator for timing functions
def timed(metric_name: str = None):
    """Decorator to time function execution."""
    def decorator(func: Callable) -> Callable:
        @wraps(func)
        def wrapper(*args, **kwargs):
            name = metric_name or func.__name__
            start = time.monotonic()
            try:
                return func(*args, **kwargs)
            finally:
                duration_ms = int((time.monotonic() - start) * 1000)
                record_check_duration(name, duration_ms)
        return wrapper
    return decorator


# Async version
def async_timed(metric_name: str = None):
    """Decorator to time async function execution."""
    def decorator(func: Callable) -> Callable:
        @wraps(func)
        async def wrapper(*args, **kwargs):
            name = metric_name or func.__name__
            start = time.monotonic()
            try:
                return await func(*args, **kwargs)
            finally:
                duration_ms = int((time.monotonic() - start) * 1000)
                record_check_duration(name, duration_ms)
        return wrapper
    return decorator


# Middleware for request timing
class PerformanceMiddleware:
    """Django middleware to track request performance."""

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        start = time.monotonic()
        response = self.get_response(request)
        duration_ms = int((time.monotonic() - start) * 1000)
        record_request_latency(request.path, duration_ms)

        # Add performance headers
        response.headers["X-Response-Time-MS"] = str(duration_ms)
        return response


# Health check endpoint data
def get_health_metrics() -> dict[str, Any]:
    """Get metrics suitable for health check endpoint."""
    stats = get_performance_stats()
    return {
        "status": "healthy",
        "metrics": stats,
    }


def check_dependencies() -> dict[str, Any]:
    """Check health of external dependencies (DB, Redis, etc.)."""
    from django.db import connection
    from django.core.cache import cache
    import time

    checks = {}

    # Database check
    try:
        start = time.monotonic()
        with connection.cursor() as cursor:
            cursor.execute("SELECT 1")
        checks["database"] = {
            "status": "healthy",
            "latency_ms": int((time.monotonic() - start) * 1000),
        }
    except Exception as e:
        checks["database"] = {
            "status": "unhealthy",
            "error": str(e),
        }

    # Redis/Cache check
    try:
        start = time.monotonic()
        test_key = "health_check_test"
        cache.set(test_key, "ok", 10)
        result = cache.get(test_key)
        cache.delete(test_key)
        checks["cache"] = {
            "status": "healthy" if result == "ok" else "degraded",
            "latency_ms": int((time.monotonic() - start) * 1000),
        }
    except Exception as e:
        checks["cache"] = {
            "status": "unhealthy",
            "error": str(e),
        }

    # Overall status
    all_healthy = all(c.get("status") == "healthy" for c in checks.values())

    return {
        "status": "healthy" if all_healthy else "degraded",
        "checks": checks,
    }


def get_health_summary() -> dict[str, Any]:
    """Get a summary of health metrics for the basic health endpoint."""
    stats = get_performance_stats()
    return {
        "scans": {
            "total": stats["scans"]["total"],
            "avg_duration_ms": round(stats["scans"]["avg_ms"], 2),
            "p95_duration_ms": stats["scans"]["p95_ms"],
        },
        "cache_hit_rate": round(stats["cache"]["hit_rate"], 4),
        "error_rate": sum(stats["errors"].values()) / max(1, stats["scans"]["total"]),
    }


# Prometheus-style metrics export
def export_prometheus_metrics() -> str:
    """Export metrics in Prometheus format."""
    stats = get_performance_stats()
    lines = [
        "# HELP vulncult_scans_total Total number of scans",
        "# TYPE vulncult_scans_total counter",
        f"vulncult_scans_total {stats['scans']['total']}",
        "",
        "# HELP vulncult_scan_duration_ms Scan duration in milliseconds",
        "# TYPE vulncult_scan_duration_ms summary",
        f"vulncult_scan_duration_ms_sum {sum(_scan_durations)}",
        f"vulncult_scan_duration_ms_count {len(_scan_durations)}",
        "",
        "# HELP vulncult_cache_hits_total Total cache hits",
        "# TYPE vulncult_cache_hits_total counter",
        f"vulncult_cache_hits_total {stats['cache']['hits']}",
        "",
        "# HELP vulncult_cache_misses_total Total cache misses",
        "# TYPE vulncult_cache_misses_total counter",
        f"vulncult_cache_misses_total {stats['cache']['misses']}",
        "",
        "# HELP vulncult_errors_total Total errors by type",
        "# TYPE vulncult_errors_total counter",
    ]

    for error_type, count in stats["errors"].items():
        lines.append(f'vulncult_errors_total{{type="{error_type}"}} {count}')

    for check_id, check_stats in stats["checks"].items():
        lines.append("")
        lines.append(f"# HELP vulncult_check_duration_ms Check {check_id} duration")
        lines.append(f"# TYPE vulncult_check_duration_ms summary")
        lines.append(f'vulncult_check_duration_ms_sum{{check="{check_id}"}} {check_stats["avg_ms"] * check_stats["count"]}')
        lines.append(f'vulncult_check_duration_ms_count{{check="{check_id}"}} {check_stats["count"]}')

    return "\n".join(lines)


__all__ = [
    "ScanMetrics",
    "track_scan",
    "record_check_duration",
    "record_request_latency",
    "record_cache_hit",
    "record_cache_miss",
    "record_error",
    "get_performance_stats",
    "reset_performance_stats",
    "timed",
    "async_timed",
    "PerformanceMiddleware",
    "get_health_metrics",
    "export_prometheus_metrics",
]