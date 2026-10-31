from __future__ import annotations

import logging
import threading
import time
from contextlib import contextmanager
from typing import Any

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

logger = logging.getLogger(__name__)

# Global session pool for connection reuse
_SESSION_POOL: dict[str, requests.Session] = {}
_POOL_LOCK = threading.Lock()
_POOL_MAX_SIZE = 100
_DEFAULT_TIMEOUT = 8.0
_MAX_BODY = 262144


def _build_session(verify_tls: bool = True) -> requests.Session:
    """Build an optimized session with connection pooling and retries."""
    session = requests.Session()
    session.trust_env = False

    # Configure connection pooling
    adapter = HTTPAdapter(
        pool_connections=20,
        pool_maxsize=50,
        max_retries=Retry(
            total=2,
            backoff_factor=0.1,
            status_forcelist=[500, 502, 503, 504],
            allowed_methods=["HEAD", "GET", "OPTIONS", "POST"],
            raise_on_status=False,
        ),
        pool_block=False,
    )
    session.mount("http://", adapter)
    session.mount("https://", adapter)

    # Default headers
    session.headers.update({
        "Connection": "keep-alive",
        "User-Agent": "VulnCultScanner/2.0 (+https://vulncult.com/security)",
        "Accept": "*/*",
    })

    return session


def _get_session(verify_tls: bool = True) -> requests.Session:
    """Get or create a pooled session."""
    key = f"verify_tls={verify_tls}"
    with _POOL_LOCK:
        if key not in _SESSION_POOL:
            if len(_SESSION_POOL) >= _POOL_MAX_SIZE:
                # Remove oldest session
                oldest = next(iter(_SESSION_POOL))
                _SESSION_POOL[oldest].close()
                del _SESSION_POOL[oldest]
            _SESSION_POOL[key] = _build_session(verify_tls)
        return _SESSION_POOL[key]


def close_all_sessions() -> None:
    """Close all pooled sessions (for graceful shutdown)."""
    with _POOL_LOCK:
        for session in _SESSION_POOL.values():
            session.close()
        _SESSION_POOL.clear()


class RequestBudget:
    """Track request budget for scan rate limiting."""
    __slots__ = ("max_requests", "timeout", "started", "used", "deadline")

    def __init__(self, max_requests: int, timeout: float):
        self.max_requests = max(1, max_requests)
        self.timeout = max(0.0, timeout)
        self.started = time.monotonic()
        self.used = 0
        self.deadline = self.started + self.timeout if self.timeout > 0 else float("inf")


_BUDGET_STATE = threading.local()


@contextmanager
def scan_budget(max_requests: int | None = None, timeout: float | None = None):
    """Context manager for scan request budget tracking."""
    from django.conf import settings

    previous = getattr(_BUDGET_STATE, "current", None)
    if previous is not None:
        yield previous
        return

    # Use defaults if settings not configured
    default_max_requests = getattr(settings, "MAX_REQUESTS_PER_SCAN", 120)
    default_timeout = getattr(settings, "SCAN_TIMEOUT_SECONDS", 120.0)

    budget = RequestBudget(
        max_requests=max_requests or int(default_max_requests),
        timeout=timeout or float(default_timeout),
    )
    _BUDGET_STATE.current = budget
    try:
        yield budget
    finally:
        try:
            del _BUDGET_STATE.current
        except AttributeError:
            pass


def request_once(
    method: str,
    url: str,
    *,
    headers: dict[str, str] | None = None,
    data: bytes | str | None = None,
    timeout: float = _DEFAULT_TIMEOUT,
    max_body: int = _MAX_BODY,
    verify_tls: bool = True,
) -> dict[str, Any]:
    """
    Optimized HTTP request with connection pooling, budget tracking, and error handling.
    """
    started = time.monotonic()
    session = _get_session(verify_tls)

    request_headers = dict(headers or {})
    # Don't override keep-alive
    request_headers.setdefault("User-Agent", session.headers["User-Agent"])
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
            return result
        remaining = budget.deadline - now
        if remaining <= 0:
            result["error"] = "scan deadline exceeded"
            result["elapsed_ms"] = int((now - started) * 1000)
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

        result.update({
            "ok": True,
            "status": response.status_code,
            "headers": {key: value for key, value in response.headers.items()},
            "body": raw.decode("utf-8", "replace"),
            "body_truncated": truncated,
            "set_cookie": set_cookie,
            "elapsed_ms": int((time.monotonic() - started) * 1000),
        })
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

    return result


def request_batch(
    requests_list: list[dict[str, Any]],
    *,
    max_concurrent: int = 10,
    timeout: float = _DEFAULT_TIMEOUT,
    verify_tls: bool = True,
) -> list[dict[str, Any]]:
    """
    Execute multiple requests concurrently using thread pool.
    Each request dict should have: method, url, headers?, data?, timeout?
    """
    from concurrent.futures import ThreadPoolExecutor, as_completed

    results = [None] * len(requests_list)

    def execute_request(idx: int, req: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        return idx, request_once(
            method=req["method"],
            url=req["url"],
            headers=req.get("headers"),
            data=req.get("data"),
            timeout=req.get("timeout", timeout),
            verify_tls=verify_tls,
        )

    with ThreadPoolExecutor(max_workers=max_concurrent) as executor:
        futures = {
            executor.submit(execute_request, i, req): i
            for i, req in enumerate(requests_list)
        }
        for future in as_completed(futures):
            idx, result = future.result()
            results[idx] = result

    return results