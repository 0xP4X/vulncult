from __future__ import annotations

import asyncio
import logging
import time
import weakref
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable, Awaitable

import httpx

logger = logging.getLogger(__name__)

# One pooled client per event loop. An httpx client is bound to the loop it
# first ran on; request threads each run their own loop, so a single global
# client fails on the second thread ("bound to a different event loop").
_CLIENTS: "weakref.WeakKeyDictionary[asyncio.AbstractEventLoop, httpx.AsyncClient]" = weakref.WeakKeyDictionary()


def _new_client() -> httpx.AsyncClient:
    limits = httpx.Limits(
        max_connections=50,
        max_keepalive_connections=20,
        keepalive_expiry=30.0,
    )
    timeout = httpx.Timeout(connect=5.0, read=10.0, write=10.0, pool=5.0)
    return httpx.AsyncClient(
        limits=limits,
        timeout=timeout,
        follow_redirects=True,
        verify=True,
        headers={
            "User-Agent": "VulnCultScanner/2.0 (+https://vulncult.com/security)",
            "Accept": "*/*",
            "Connection": "keep-alive",
        },
    )


async def get_async_client() -> httpx.AsyncClient:
    """The pooled async HTTP client for the running event loop."""
    loop = asyncio.get_running_loop()
    client = _CLIENTS.get(loop)
    if client is None or client.is_closed:
        client = _new_client()
        _CLIENTS[loop] = client
    return client


async def close_async_client() -> None:
    """Close the running loop's client."""
    client = _CLIENTS.pop(asyncio.get_running_loop(), None)
    if client is not None:
        await client.aclose()


@dataclass
class AsyncRequestBudget:
    """Async request budget tracking."""
    max_requests: int
    timeout: float
    started: float = field(default_factory=time.monotonic)
    used: int = 0

    @property
    def deadline(self) -> float:
        return self.started + self.timeout if self.timeout > 0 else float("inf")

    @property
    def remaining_time(self) -> float:
        return max(0.0, self.deadline - time.monotonic())


_ASYNC_BUDGET: asyncio.Task | None = None
_BUDGET_STATE = {}


async def async_scan_budget(max_requests: int, timeout: float):
    """Async context manager for request budget."""
    budget = AsyncRequestBudget(max_requests, timeout)
    task = asyncio.current_task()
    if task:
        _BUDGET_STATE[id(task)] = budget
    try:
        yield budget
    finally:
        if task:
            _BUDGET_STATE.pop(id(task), None)


def get_async_budget() -> AsyncRequestBudget | None:
    """Get current task's budget."""
    task = asyncio.current_task()
    if task:
        return _BUDGET_STATE.get(id(task))
    return None


async def async_request_once(
    method: str,
    url: str,
    *,
    headers: dict[str, str] | None = None,
    data: bytes | str | None = None,
    timeout: float = 8.0,
    max_body: int = 262144,
    verify_tls: bool = True,
) -> dict[str, Any]:
    """
    Async HTTP request with budget tracking and connection pooling.
    """
    started = time.monotonic()
    client = await get_async_client()

    request_headers = dict(headers or {})
    request_headers.setdefault("User-Agent", "VulnCultScanner/2.0 (+https://vulncult.com/security)")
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

    budget = get_async_budget()
    if budget is not None:
        now = time.monotonic()
        if budget.max_requests > 0 and budget.used >= budget.max_requests:
            result["error"] = "scan request budget exhausted"
            result["elapsed_ms"] = int((now - started) * 1000)
            return result
        remaining = budget.remaining_time
        if remaining <= 0:
            result["error"] = "scan deadline exceeded"
            result["elapsed_ms"] = int((now - started) * 1000)
            return result
        timeout = min(timeout, max(0.1, remaining))
        budget.used += 1

    try:
        # Build request
        req = client.build_request(
            method,
            url,
            headers=request_headers,
            data=data,
            timeout=timeout,
        )

        # Send with streaming for body limit
        response = await client.send(req, stream=True)

        # Read body with limit
        body_chunks = []
        total_bytes = 0
        async for chunk in response.aiter_raw():
            total_bytes += len(chunk)
            if total_bytes > max_body:
                body_chunks.append(chunk[:max_body - (total_bytes - len(chunk))])
                break
            body_chunks.append(chunk)

        body = b"".join(body_chunks)
        truncated = total_bytes > max_body

        result.update({
            "ok": True,
            "status": response.status_code,
            "headers": dict(response.headers),
            "body": body.decode("utf-8", "replace"),
            "body_truncated": truncated,
            "set_cookie": response.headers.get_list("set-cookie"),
            "elapsed_ms": int((time.monotonic() - started) * 1000),
        })
    except httpx.TimeoutException:
        result["error"] = "request timed out"
    except httpx.ConnectError as exc:
        result["error"] = f"connection error: {exc}"
    except httpx.RequestError as exc:
        result["error"] = f"request error: {exc}"
    finally:
        result["elapsed_ms"] = result["elapsed_ms"] or int((time.monotonic() - started) * 1000)

    return result


async def async_request_batch(
    requests_list: list[dict[str, Any]],
    *,
    max_concurrent: int = 20,
    timeout: float = 8.0,
    verify_tls: bool = True,
) -> list[dict[str, Any]]:
    """Execute multiple async requests concurrently with semaphore."""
    semaphore = asyncio.Semaphore(max_concurrent)

    async def bounded_request(req: dict[str, Any]) -> dict[str, Any]:
        async with semaphore:
            return await async_request_once(
                method=req["method"],
                url=req["url"],
                headers=req.get("headers"),
                data=req.get("data"),
                timeout=req.get("timeout", timeout),
                verify_tls=verify_tls,
            )

    tasks = [bounded_request(req) for req in requests_list]
    return await asyncio.gather(*tasks)


@dataclass
class CheckTask:
    """Represents a check to be executed asynchronously."""
    check_id: str
    name: str
    coro: Awaitable[Any]
    priority: int = 0  # Higher = run first
    dependencies: list[str] = field(default_factory=list)


class AsyncCheckExecutor:
    """
    Execute checks asynchronously with dependency resolution and prioritization.
    """

    def __init__(
        self,
        max_concurrent: int = 15,
        default_timeout: float = 30.0,
    ):
        self.max_concurrent = max_concurrent
        self.default_timeout = default_timeout
        self._semaphore = asyncio.Semaphore(max_concurrent)
        self._results: dict[str, Any] = {}
        self._completed: set[str] = set()
        self._failed: set[str] = set()

    async def execute(
        self,
        tasks: list[CheckTask],
    ) -> dict[str, Any]:
        """Execute all tasks respecting dependencies and priorities."""
        # Sort by priority (highest first)
        tasks_by_priority = sorted(tasks, key=lambda t: -t.priority)

        # Build dependency graph
        task_map = {t.check_id: t for t in tasks_by_priority}
        pending = set(task_map.keys())

        # Execute in waves based on dependencies
        while pending:
            # Find tasks with satisfied dependencies
            ready = [
                task_map[tid] for tid in pending
                if all(dep in self._completed for dep in task_map[tid].dependencies)
            ]

            if not ready:
                # Circular dependency or missing dependency
                for tid in pending:
                    if tid not in self._completed and tid not in self._failed:
                        logger.warning(f"Check {tid} has unsatisfied dependencies, executing anyway")
                        ready = [task_map[tid]]
                        break

            # Execute ready tasks concurrently
            if ready:
                await self._execute_wave(ready)
                for task in ready:
                    pending.discard(task.check_id)
                    if task.check_id in self._results:
                        self._completed.add(task.check_id)
                    else:
                        self._failed.add(task.check_id)
            else:
                break

        return self._results

    async def _execute_wave(self, tasks: list[CheckTask]) -> None:
        """Execute a wave of independent tasks concurrently."""
        async def run_task(task: CheckTask) -> tuple[str, Any]:
            async with self._semaphore:
                try:
                    result = await asyncio.wait_for(task.coro, timeout=self.default_timeout)
                    return task.check_id, result
                except Exception as e:
                    logger.exception(f"Check {task.check_id} failed: {e}")
                    return task.check_id, e

        futures = [run_task(task) for task in tasks]
        for coro in asyncio.as_completed(futures):
            check_id, result = await coro
            if isinstance(result, Exception):
                self._results[check_id] = {"error": str(result), "status": "error"}
            else:
                self._results[check_id] = result


# Smart scan scheduler - determines optimal check order
class SmartScanScheduler:
    """
    Intelligently schedules checks based on:
    - Target characteristics (from reachability)
    - Historical scan data
    - Check interdependencies
    - Risk-based prioritization
    """

    # Check priority weights (higher = more important)
    CHECK_PRIORITIES = {
        "scope": 100,
        "reachability": 95,
        "tls": 90,
        "tls_certificate": 85,
        "hsts": 80,
        "security_headers": 75,
        "cookies": 70,
        "cors": 65,
        "exposure": 60,
        "server_disclosure": 55,
        "tech_fingerprint": 50,
        "listing": 45,
        "api_discovery": 40,
        "redirects": 35,
        "methods": 30,
        "robots": 25,
        "securitytxt": 20,
        "cdn_waf": 15,
        "mixed_content": 10,
        "csp_deep": 5,
        "clickjacking": 5,
        "subresource": 5,
        "infoleak": 5,
        "cache_headers": 5,
        "js_deps": 5,
        "cookies_deep": 5,
        "cors_deep": 5,
        "methods_deep": 5,
        "hsts_preload": 5,
        "email_auth": 5,
        "tls_protocols": 5,
    }

    # Check groups that can run in parallel
    PARALLEL_GROUPS = [
        ["security_headers", "cookies", "disclosure", "tech_fingerprint", "cdn_waf", "js_deps", "cache_headers"],
        ["cors", "methods", "listing", "exposure", "securitytxt", "robots", "api_discovery", "redirects"],
        ["tls", "hsts", "tls_certificate", "tls_protocols", "hsts_preload"],
    ]

    @classmethod
    def create_plan(
        cls,
        target_url: str,
        requested: list[str],
        meta: dict[str, Any] | None = None,
    ) -> list[CheckTask]:
        """Create an optimized execution plan."""
        from verifier import Target, parse_target, check_reachability

        plan: list[CheckTask] = []

        # Always run scope and reachability first
        target = parse_target(target_url, "configured")

        # Add scope check
        plan.append(CheckTask(
            check_id="scope",
            name="Scope and authorization",
            coro=asyncio.sleep(0),  # Placeholder
            priority=cls.CHECK_PRIORITIES.get("scope", 100),
        ))

        # Add reachability
        plan.append(CheckTask(
            check_id="reachability",
            name="Target reachability",
            coro=asyncio.sleep(0),  # Placeholder
            priority=cls.CHECK_PRIORITIES.get("reachability", 95),
        ))

        # Add requested checks with dependencies
        for check_id in requested:
            if check_id in {"scope", "reachability"}:
                continue

            priority = cls.CHECK_PRIORITIES.get(check_id, 10)
            dependencies = []

            # Some checks depend on reachability
            if check_id not in {"scope"}:
                dependencies.append("reachability")

            # TLS checks depend on HTTPS
            if check_id in {"tls", "hsts", "tls_certificate", "tls_protocols", "hsts_preload"}:
                if meta and meta.get("scheme") != "https":
                    dependencies.append("tls")  # Will be skipped if not HTTPS

            # PHP checks depend on version
            if check_id in {"deployment", "session_exposure"}:
                dependencies.append("version")

            # Create the actual coroutine
            coro = cls._create_check_coro(check_id, target, meta)

            plan.append(CheckTask(
                check_id=check_id,
                name=check_id.replace("_", " ").title(),
                coro=coro,
                priority=priority,
                dependencies=dependencies,
            ))

        return plan

    @staticmethod
    def _create_check_coro(check_id: str, target, meta: dict[str, Any] | None):
        """Create the actual coroutine for a check."""
        # This would import the actual check functions
        async def dummy_check():
            return {"status": "info", "summary": f"{check_id} check completed"}
        return dummy_check()


# Adaptive timeout calculator
class AdaptiveTimeout:
    """
    Dynamically calculates timeouts based on:
    - Historical response times
    - Target responsiveness
    - Current scan budget
    """

    def __init__(self):
        self._history: dict[str, list[float]] = {}
        self._lock = asyncio.Lock()

    async def record_latency(self, target: str, latency_ms: float) -> None:
        """Record a latency measurement."""
        async with self._lock:
            if target not in self._history:
                self._history[target] = []
            self._history[target].append(latency_ms)
            # Keep only last 50 measurements
            if len(self._history[target]) > 50:
                self._history[target] = self._history[target][-50:]

    async def get_timeout(self, target: str, default: float = 8.0) -> float:
        """Calculate adaptive timeout based on history."""
        async with self._lock:
            history = self._history.get(target, [])

        if not history:
            return default

        # Use 95th percentile + buffer
        sorted_history = sorted(history)
        idx = int(len(sorted_history) * 0.95)
        p95 = sorted_history[min(idx, len(sorted_history) - 1)]

        # Add 50% buffer, cap at 30 seconds
        timeout = min(p95 * 1.5, 30.0)
        return max(timeout, 2.0)  # Minimum 2 seconds

    def get_timeout_sync(self, target: str, default: float = 8.0) -> float:
        """Synchronous version."""
        history = self._history.get(target, [])
        if not history:
            return default
        sorted_history = sorted(history)
        idx = int(len(sorted_history) * 0.95)
        p95 = sorted_history[min(idx, len(sorted_history) - 1)]
        timeout = min(p95 * 1.5, 30.0)
        return max(timeout, 2.0)


# Global adaptive timeout instance
adaptive_timeout = AdaptiveTimeout()


# Request coalescing - combine similar requests
class RequestCoalescer:
    """
    Coalesce identical requests made within a time window.
    Useful for repeated checks against the same endpoint.
    """

    def __init__(self, window_ms: int = 100):
        self.window_ms = window_ms
        self._pending: dict[str, asyncio.Future] = {}
        self._lock = asyncio.Lock()
        self._timestamps: dict[str, float] = {}

    async def coalesce(
        self,
        key: str,
        factory: Callable[[], Awaitable[Any]],
    ) -> Any:
        """Execute or return cached result for identical requests."""
        now = time.monotonic() * 1000

        async with self._lock:
            # Check if we have a recent pending request
            if key in self._pending:
                last_time = self._timestamps.get(key, 0)
                if now - last_time < self.window_ms:
                    # Return existing future
                    return await self._pending[key]

            # Create new future
            future = asyncio.create_task(factory())
            self._pending[key] = future
            self._timestamps[key] = now

        try:
            result = await future
            return result
        finally:
            async with self._lock:
                self._pending.pop(key, None)
                self._timestamps.pop(key, None)


# Global request coalescer
request_coalescer = RequestCoalescer()


# Circuit breaker for failing targets
class CircuitBreaker:
    """
    Prevents repeated attempts to failing targets.
    """

    def __init__(
        self,
        failure_threshold: int = 5,
        recovery_timeout: float = 60.0,
        half_open_requests: int = 3,
    ):
        self.failure_threshold = failure_threshold
        self.recovery_timeout = recovery_timeout
        self.half_open_requests = half_open_requests
        self._failures: dict[str, int] = {}
        self._last_failure: dict[str, float] = {}
        self._state: dict[str, str] = {}  # closed, open, half-open
        self._half_open_count: dict[str, int] = {}
        self._lock = asyncio.Lock()

    async def call(self, target: str, func: Callable[[], Awaitable[Any]]) -> Any:
        """Execute with circuit breaker protection."""
        async with self._lock:
            state = self._state.get(target, "closed")
            now = time.monotonic()

            if state == "open":
                if now - self._last_failure.get(target, 0) > self.recovery_timeout:
                    self._state[target] = "half-open"
                    self._half_open_count[target] = 0
                else:
                    raise CircuitOpenError(f"Circuit open for {target}")

            if state == "half-open":
                if self._half_open_count.get(target, 0) >= self.half_open_requests:
                    raise CircuitOpenError(f"Circuit half-open limit reached for {target}")
                self._half_open_count[target] = self._half_open_count.get(target, 0) + 1

        try:
            result = await func()
            async with self._lock:
                self._failures[target] = 0
                self._state[target] = "closed"
            return result
        except Exception as e:
            async with self._lock:
                self._failures[target] = self._failures.get(target, 0) + 1
                self._last_failure[target] = time.monotonic()
                if self._failures[target] >= self.failure_threshold:
                    self._state[target] = "open"
            raise

    def is_open(self, target: str) -> bool:
        """Check if circuit is open for target."""
        return self._state.get(target, "closed") == "open"


class CircuitOpenError(Exception):
    """Raised when circuit breaker is open."""
    pass


# Global circuit breaker
circuit_breaker = CircuitBreaker()


# Export
__all__ = [
    "get_async_client",
    "close_async_client",
    "async_request_once",
    "async_request_batch",
    "async_scan_budget",
    "get_async_budget",
    "AsyncRequestBudget",
    "CheckTask",
    "AsyncCheckExecutor",
    "SmartScanScheduler",
    "AdaptiveTimeout",
    "adaptive_timeout",
    "RequestCoalescer",
    "request_coalescer",
    "CircuitBreaker",
    "circuit_breaker",
    "CircuitOpenError",
]