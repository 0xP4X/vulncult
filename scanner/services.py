from __future__ import annotations

import hashlib
import logging
import threading
import time
from collections import defaultdict, deque
from typing import Any

from django.conf import settings
from django.core.cache import cache

from lab import LabManager
from scanner.models import CheckResult, Finding, Run
from verifier import sanitize_report

logger = logging.getLogger(__name__)
RATE_LIMIT_USE_CACHE = getattr(settings, "RATE_LIMIT_BACKEND", "memory") == "cache"


class RateLimiter:
    def __init__(
        self,
        limit: int,
        window: int,
        *,
        use_cache: bool = False,
        name: str = "default",
    ) -> None:
        self.limit = max(1, limit)
        self.window = max(1, window)
        self.use_cache = use_cache
        self.name = name
        self.hits: dict[str, deque[float]] = defaultdict(deque)
        self.lock = threading.Lock()

    def _cache_key(self, key: str, bucket: int | None = None) -> str:
        digest = hashlib.sha256(key.encode("utf-8", "replace")).hexdigest()[:32]
        slot = int(time.time() // self.window) if bucket is None else bucket
        return f"vv:rate:{self.name}:{digest}:{slot}"

    def allow(self, key: str) -> bool:
        if self.use_cache:
            try:
                cache_key = self._cache_key(key)
                if cache.add(cache_key, 1, timeout=self.window + 1):
                    count = 1
                else:
                    try:
                        count = cache.incr(cache_key)
                    except ValueError:
                        cache.set(cache_key, 1, timeout=self.window + 1)
                        count = 1
                return count <= self.limit
            except Exception:
                logger.exception("shared rate limiter failed; using process memory")
        now = time.monotonic()
        with self.lock:
            bucket = self.hits[key]
            while bucket and now - bucket[0] > self.window:
                bucket.popleft()
            if len(bucket) >= self.limit:
                return False
            bucket.append(now)
            return True

    def reset(self, key: str) -> None:
        if self.use_cache:
            try:
                cache.delete(self._cache_key(key))
            except Exception:
                logger.exception("shared rate limiter reset failed")
        with self.lock:
            self.hits.pop(key, None)


rate_limiter = RateLimiter(
    settings.RATE_LIMIT, settings.RATE_WINDOW, use_cache=RATE_LIMIT_USE_CACHE, name="public"
)
lead_limiter = RateLimiter(
    settings.LEAD_RATE_LIMIT,
    settings.LEAD_RATE_WINDOW,
    use_cache=RATE_LIMIT_USE_CACHE,
    name="lead",
)
event_limiter = RateLimiter(
    settings.EVENT_RATE_LIMIT,
    settings.EVENT_RATE_WINDOW,
    use_cache=RATE_LIMIT_USE_CACHE,
    name="event",
)
checkout_limiter = RateLimiter(10, 600, use_cache=RATE_LIMIT_USE_CACHE, name="checkout")
auth_limiter = RateLimiter(
    settings.AUTH_RATE_LIMIT,
    settings.AUTH_RATE_WINDOW,
    use_cache=RATE_LIMIT_USE_CACHE,
    name="auth",
)
login_limiter = RateLimiter(10, 900, use_cache=RATE_LIMIT_USE_CACHE, name="login")
key_limiter = RateLimiter(10, 600, use_cache=RATE_LIMIT_USE_CACHE, name="key")
assessment_limiter = RateLimiter(10, 600, use_cache=RATE_LIMIT_USE_CACHE, name="assessments")
api_limiter = RateLimiter(
    settings.API_RATE_LIMIT,
    settings.API_RATE_WINDOW,
    use_cache=RATE_LIMIT_USE_CACHE,
    name="api",
)
scan_semaphore = threading.BoundedSemaphore(max(1, settings.MAX_CONCURRENT_RUNS))
_lab_manager: LabManager | None = None
_lab_lock = threading.Lock()


def get_lab_manager() -> LabManager:
    global _lab_manager
    with _lab_lock:
        if _lab_manager is None:
            _lab_manager = LabManager(autostart=settings.LAB_AUTOSTART)
        return _lab_manager


def save_run(report: dict[str, Any], max_runs: int | None = None, owner=None) -> Run:
    run = Run.from_report(sanitize_report(report), owner=owner)
    run.save()
    try:
        sync_run_details(run)
    except Exception:
        logger.exception("could not persist normalized report details for %s", run.id)
    keep = max(1, settings.MAX_RUNS if max_runs is None else max_runs)
    if owner is not None and getattr(owner, "pk", None):
        scope = Run.objects.filter(owner=owner)
    else:
        scope = Run.objects.filter(owner__isnull=True)
    stale_ids = list(scope.order_by("-created_at").values_list("id", flat=True)[keep:])
    if stale_ids:
        Run.objects.filter(id__in=stale_ids).delete()
    return run


def sync_run_details(run: Run) -> int:
    """Replace the normalized check/finding rows for a saved run."""
    report = run.report if isinstance(run.report, dict) else {}
    raw_checks = report.get("checks") or []
    seen: dict[str, dict[str, Any]] = {}
    for raw in raw_checks:
        if not isinstance(raw, dict):
            continue
        check_id = str(raw.get("id") or "").strip()[:128]
        if check_id and check_id not in seen:
            seen[check_id] = raw
    CheckResult.objects.filter(run=run).delete()
    if not seen:
        return 0
    finding_statuses = {"fail", "warn", "confirmed"}
    rows = []
    for check_id, raw in seen.items():
        status = str(raw.get("status") or "unknown")[:24]
        duration = raw.get("duration_ms")
        rows.append(
            CheckResult(
                run=run,
                check_id=check_id,
                title=str(raw.get("title") or check_id)[:255],
                status=status,
                severity=str(raw.get("severity") or "info")[:16],
                summary=str(raw.get("summary") or ""),
                module=str(raw.get("module") or "")[:64],
                module_name=str(raw.get("module_name") or "")[:128],
                recommendation=str(raw.get("recommendation") or ""),
                evidence=raw.get("evidence") if isinstance(raw.get("evidence"), dict) else {},
                duration_ms=duration if isinstance(duration, int) else None,
                confidence=str(raw.get("confidence") or "")[:16],
                is_finding=status in finding_statuses,
            )
        )
    CheckResult.objects.bulk_create(rows)
    stored = {row.check_id: row for row in CheckResult.objects.filter(run=run)}
    finding_rows = []
    for check_id in seen:
        row = stored[check_id]
        if not row.is_finding:
            continue
        finding_rows.append(
            Finding(
                run=run,
                check_result=row,
                check_id=check_id,
                title=row.title,
                status=row.status,
                severity=row.severity,
                summary=row.summary,
                module=row.module,
                module_name=row.module_name,
                recommendation=row.recommendation,
            )
        )
    Finding.objects.bulk_create(finding_rows)
    return len(rows)


def list_runs() -> list[dict[str, Any]]:
    return [run.to_summary() for run in Run.objects.order_by("-created_at")]


def get_run(run_id: str) -> dict[str, Any] | None:
    run = Run.objects.filter(id=run_id).first()
    return run.report if run else None
