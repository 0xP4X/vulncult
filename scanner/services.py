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
from opensearchpy import OpenSearch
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

    def get_remaining(self, key: str) -> int:
        """Get remaining requests for a key."""
        if self.use_cache:
            try:
                cache_key = self._cache_key(key)
                count = cache.get(cache_key)
                if count is None:
                    return self.limit
                return max(0, self.limit - int(count))
            except Exception:
                pass
        now = time.monotonic()
        with self.lock:
            bucket = self.hits.get(key, deque())
            while bucket and now - bucket[0] > self.window:
                bucket.popleft()
            return max(0, self.limit - len(bucket))

    def get_limit(self) -> int:
        return self.limit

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
_opensearch: OpenSearch | None = None
_opensearch_lock = threading.Lock()


def _opensearch_client() -> OpenSearch | None:
    """Build a client once; return None when search is disabled or unreachable."""
    global _opensearch
    if not settings.OPENSEARCH_ENABLED or not settings.OPENSEARCH_URL:
        return None
    if _opensearch is not None:
        return _opensearch
    with _opensearch_lock:
        if _opensearch is None:
            try:
                client = OpenSearch(
                    hosts=[settings.OPENSEARCH_URL],
                    http_auth=(settings.OPENSEARCH_USERNAME, settings.OPENSEARCH_PASSWORD)
                    if settings.OPENSEARCH_USERNAME
                    else None,
                    use_ssl=settings.OPENSEARCH_URL.startswith("https"),
                    verify_certs=settings.OPENSEARCH_VERIFY_CERTS,
                    timeout=5,
                )
                ensure_search_index(client)
                _opensearch = client
            except Exception:
                logger.exception("opensearch client unavailable; search disabled")
                return None
    return _opensearch


RUN_INDEX_SETTINGS = {
    "settings": {
        "index": {"number_of_shards": 1, "number_of_replicas": 0},
        "analysis": {
            "analyzer": {
                "vv_path": {"type": "pattern", "pattern": "[/\\\\.]"},
            }
        },
    },
    "mappings": {
        "properties": {
            "run_id": {"type": "keyword"},
            "owner_id": {"type": "keyword"},
            "target": {"type": "text", "analyzer": "vv_path"},
            "url": {"type": "text", "analyzer": "vv_path"},
            "profile": {"type": "keyword"},
            "risk": {"type": "keyword"},
            "headline": {"type": "text"},
            "findings": {"type": "integer"},
            "checks": {"type": "integer"},
            "authorized": {"type": "boolean"},
            "modules": {"type": "keyword"},
            "created_at": {"type": "date"},
            "findings_flat": {
                "type": "nested",
                "properties": {
                    "check_id": {"type": "keyword"},
                    "title": {"type": "text"},
                    "summary": {"type": "text"},
                    "recommendation": {"type": "text"},
                    "severity": {"type": "keyword"},
                    "status": {"type": "keyword"},
                    "module": {"type": "keyword"},
                    "cves": {"type": "keyword"},
                }
            },
        }
    },
}


def ensure_search_index(client: OpenSearch) -> None:
    if not client.indices.exists(index=settings.OPENSEARCH_INDEX):
        client.indices.create(
            index=settings.OPENSEARCH_INDEX,
            body=RUN_INDEX_SETTINGS,
            ignore=400,
        )


def run_document(run: Run) -> dict[str, Any]:
    report = run.report if isinstance(run.report, dict) else {}
    summary = report.get("summary") or {}
    checks = report.get("checks") or []
    findings = [
        {
            "check_id": check.get("id") or "",
            "title": check.get("title") or "",
            "summary": check.get("summary") or "",
            "recommendation": check.get("recommendation") or "",
            "severity": check.get("severity") or "",
            "status": check.get("status") or "",
            "module": check.get("module") or "",
            "cves": check.get("cves") or [],
        }
        for check in checks
        if check.get("status") in {"fail", "warn", "confirmed"}
    ]
    return {
        "run_id": run.id,
        "owner_id": str(run.owner_id) if run.owner_id else "",
        "target": run.target,
        "url": run.target,
        "profile": run.profile,
        "risk": run.risk,
        "headline": run.headline,
        "findings": run.findings,
        "checks": len(checks),
        "authorized": run.authorized,
        "modules": run.modules,
        "created_at": run.created_at.isoformat(),
        "findings_flat": findings,
    }


def index_run(run: Run) -> None:
    """Best-effort: search failures must not fail a scan."""
    client = _opensearch_client()
    if client is None:
        return
    try:
        client.index(
            index=settings.OPENSEARCH_INDEX,
            id=run.id,
            body=run_document(run),
            refresh="wait_for",
        )
    except Exception:
        logger.exception("failed to index run %s in opensearch", run.id)


def remove_run(run_id: str) -> None:
    client = _opensearch_client()
    if client is None:
        return
    try:
        client.delete(index=settings.OPENSEARCH_INDEX, id=run_id, ignore=[404])
    except Exception:
        logger.exception("failed to remove run %s from opensearch", run_id)


def search_runs(
    query: str,
    *,
    owner_id: int | None = None,
    staff: bool = False,
    limit: int = 20,
    offset: int = 0,
) -> dict[str, Any]:
    """Full-text search over runs the viewer is allowed to see.

    Uses OpenSearch when configured; otherwise falls back to a database query so
    search still works on single-node deployments.
    """
    client = _opensearch_client()
    if client is None:
        return _search_runs_db(
            query, owner_id=owner_id, staff=staff, limit=limit, offset=offset
        )
    filters: list[dict[str, Any]] = []
    if not staff:
        filters.append(
            {"term": {"owner_id": str(owner_id)}} if owner_id else {"term": {"owner_id": ""}}
        )
    body: dict[str, Any] = {
        "query": {
            "bool": {
                "filter": filters,
                "should": [
                    {
                        "match": {
                            "target": {
                                "query": query,
                                "fuzziness": "AUTO",
                                "operator": "and",
                            }
                        }
                    },
                    {"match": {"headline": {"query": query, "fuzziness": "AUTO"}}},
                    {
                        "nested": {
                            "path": "findings_flat",
                            "query": {
                                "multi_match": {
                                    "query": query,
                                    "fields": [
                                        "findings_flat.title",
                                        "findings_flat.summary",
                                        "findings_flat.recommendation",
                                        "findings_flat.cves",
                                    ],
                                    "fuzziness": "AUTO",
                                }
                            },
                            "inner_hits": {
                                "size": 3,
                                "_source": [
                                    "findings_flat.check_id",
                                    "findings_flat.title",
                                    "findings_flat.severity",
                                    "findings_flat.cves",
                                ],
                            },
                        }
                    },
                ],
                "minimum_should_match": 1,
            }
        },
        "size": min(50, max(1, limit)),
        "from": max(0, offset),
    }
    try:
        response = client.search(index=settings.OPENSEARCH_INDEX, body=body)
    except Exception:
        logger.exception("opensearch query failed")
        return {"results": [], "total": 0, "error": "search query failed"}
    hits = response.get("hits", {})
    total = int(hits.get("total", {}).get("value", 0))
    results = []
    for hit in hits.get("hits", []):
        source = hit.get("_source", {})
        matched = []
        for inner in (
            hit.get("inner_hits", {})
            .get("findings_flat", {})
            .get("hits", {})
            .get("hits", [])
        ):
            matched.append(inner.get("_source", {}))
        results.append(
            {
                "run_id": source.get("run_id"),
                "target": source.get("target"),
                "profile": source.get("profile"),
                "risk": source.get("risk"),
                "headline": source.get("headline"),
                "findings": source.get("findings"),
                "created_at": source.get("created_at"),
                "matched_findings": matched,
            }
        )
    return {"results": results, "total": total}


def _search_runs_db(
    query: str,
    *,
    owner_id: int | None = None,
    staff: bool = False,
    limit: int = 20,
    offset: int = 0,
) -> dict[str, Any]:
    """Database-backed full-text fallback for run search (no OpenSearch)."""
    from django.db.models import Q

    from scanner.models import CheckResult, Run

    needle = query.strip()
    qs = Run.objects.all()
    if not staff and owner_id is not None:
        qs = qs.filter(owner_id=owner_id)
    terms = [term for term in needle.split() if term]
    for term in terms:
        qs = qs.filter(
            Q(target__icontains=term)
            | Q(headline__icontains=term)
            | Q(id__icontains=term)
            | Q(normalized_findings__title__icontains=term)
            | Q(normalized_checks__title__icontains=term)
        )
    qs = qs.distinct().order_by("-created_at")

    total = qs.count()
    page = list(qs[offset : offset + limit])
    matched: dict[str, list[dict[str, Any]]] = {}
    if page and terms:
        run_ids = [run.id for run in page]
        rows = CheckResult.objects.filter(run_id__in=run_ids)
        for term in terms:
            rows = rows.filter(
                Q(title__icontains=term) | Q(summary__icontains=term)
            )
        for row in rows[:60]:
            bucket = matched.setdefault(row.run_id, [])
            if len(bucket) < 3:
                bucket.append(
                    {
                        "check_id": row.check_id,
                        "title": row.title,
                        "severity": row.severity,
                    }
                )

    results = []
    for run in page:
        results.append(
            {
                "run_id": run.id,
                "target": run.target,
                "profile": run.profile,
                "risk": run.risk,
                "headline": run.headline,
                "findings": run.findings,
                "created_at": run.created_at.isoformat(),
                "matched_findings": matched.get(run.id, []),
            }
        )
    return {"results": results, "total": total}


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
    if owner is not None and getattr(owner, "pk", None):
        try:
            from scanner.asset_views import seed_asset_from_run

            seed_asset_from_run(owner, run)
        except Exception:
            logger.exception("asset inventory update failed for run %s", run.id)
    keep = max(1, settings.MAX_RUNS if max_runs is None else max_runs)
    if owner is not None and getattr(owner, "pk", None):
        scope = Run.objects.filter(owner=owner)
    else:
        scope = Run.objects.filter(owner__isnull=True)
    stale_ids = list(scope.order_by("-created_at").values_list("id", flat=True)[keep:])
    if stale_ids:
        Run.objects.filter(id__in=stale_ids).delete()
        for stale_id in stale_ids:
            remove_run(stale_id)
    index_run(run)
    if owner is not None and getattr(owner, "pk", None):
        from scanner.ledger import record_run

        record_run(run)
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
