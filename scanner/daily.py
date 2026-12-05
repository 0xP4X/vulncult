"""Once-a-day maintenance run by the worker process on each schedule poll.

The worker calls ``run_daily_tasks()`` every schedule poll (about once a
minute). The first call of each UTC day claims a ``DailyTaskRun`` row and runs
the vulnerability catalogue sync followed by exposure alerts, in a background
thread so scheduled scans keep being polled while the feeds download. The claim
row makes the run happen once a day across every worker process; a module lock
keeps at most one run in flight per process.

A worker killed mid-sync (every deploy restarts it) leaves its sync row at
``running``. ``recover_interrupted`` fails such rows once they are older than
``STALE_RUNNING_AFTER`` and releases today's claim when nothing finished today,
so the restarted worker runs the day again.
"""
from __future__ import annotations

import logging
import threading
from datetime import datetime, timedelta, timezone as dt_timezone

from django.db.models.functions import Coalesce

from django.db import close_old_connections, connections, transaction
from django.utils import timezone

from scanner.models import CatalogueSync, DailyTaskRun
from scanner.vulns.alerts import evaluate_alerts
from scanner.vulns.sync import changed_cves, last_nvd_sync_start, sync_catalogue

logger = logging.getLogger(__name__)

TASK_NAME = "vuln_catalogue"
FULL_NVD_WEEKDAY = 6  # Sunday (UTC): re-read NVD in full so withdrawn ranges are pruned
STALE_RUNNING_AFTER = timedelta(minutes=15)  # with no heartbeat for this long, the run is dead
INTERRUPTED = "interrupted (worker restarted)"

_in_flight = threading.Lock()
_worker: threading.Thread | None = None
_recovered = False  # recover_interrupted has run in this process


def run_daily_tasks(*, now: datetime | None = None, background: bool = True) -> bool:
    """Start today's catalogue sync and alerts if not yet claimed; never raises.

    Returns True when this call claimed the day and started the run (in a
    background thread, or inline with ``background=False``), False otherwise.
    """
    global _worker
    if not _in_flight.acquire(blocking=False):
        return False  # the previous run is still going; leave today unclaimed
    handed_off = False
    try:
        now = now or timezone.now()
        day = now.astimezone(dt_timezone.utc).date()
        recover_interrupted(now=now, day=day)
        with transaction.atomic():
            _, created = DailyTaskRun.objects.get_or_create(name=TASK_NAME, day=day)
        if not created:
            return False
        logger.info("daily tasks: claimed %s for %s", TASK_NAME, day)
        if not background:
            _run(day)
            return True
        _worker = threading.Thread(target=_thread_main, args=(day,), name="vulncult-daily", daemon=True)
        _worker.start()
        handed_off = True  # the thread releases the lock when it finishes
        return True
    except Exception:
        logger.exception("daily tasks: could not start %s", TASK_NAME)
        return False
    finally:
        if not handed_off:
            _in_flight.release()


def recover_interrupted(*, now: datetime, day) -> None:
    """Fail sync rows a killed worker left ``running``; free today's claim if the run was lost.

    Called only while this process has no run in flight. Stale rows are checked
    on every call (one indexed query); today's claim is reconsidered on the
    first call per process and whenever a stale row was just failed.
    """
    global _recovered
    failed = 0
    for row in CatalogueSync.objects.filter(status=CatalogueSync.Status.RUNNING).annotate(
        last_seen=Coalesce("heartbeat_at", "started_at")
    ).filter(last_seen__lt=now - STALE_RUNNING_AFTER):
        _mark_failed(row, INTERRUPTED)
        failed += 1
    if failed:
        logger.warning("daily tasks: failed %d interrupted catalogue sync(s)", failed)
    if _recovered and not failed:
        return
    _recovered = True
    claim = DailyTaskRun.objects.filter(name=TASK_NAME, day=day).first()
    if claim is None:
        return
    since_claim = CatalogueSync.objects.filter(started_at__gte=claim.created_at)
    if since_claim.filter(status=CatalogueSync.Status.RUNNING).exists():
        return  # still going (or not yet stale); leave it be
    finished = [row for row in since_claim if (row.errors or {}).get("daily") != INTERRUPTED]
    if finished:
        return
    claim.delete()
    logger.warning("daily tasks: %s for %s was interrupted; released the claim to run it again", TASK_NAME, day)


def _thread_main(day) -> None:
    try:
        close_old_connections()
        _run(day)
    finally:
        try:
            connections.close_all()
        except Exception:
            logger.exception("daily tasks: closing database connections failed")
        _in_flight.release()


def _run(day) -> None:
    """Catalogue sync then alerts; logs and records every failure instead of raising."""
    own: list[int] = []
    try:
        _catalogue_and_alerts(day, own)
    except Exception as exc:
        logger.exception("daily tasks: %s failed", TASK_NAME)
        _fail_own_sync(own, exc)


def _catalogue_and_alerts(day, own: list[int]) -> None:
    had_good_sync = CatalogueSync.latest_ok() is not None
    since = None if day.weekday() == FULL_NVD_WEEKDAY else last_nvd_sync_start()
    sync = sync_catalogue(since=since, on_start=lambda row: own.append(row.pk))
    logger.info("daily tasks: catalogue sync %s counts=%s errors=%s", sync.status, sync.counts, sync.errors)
    if sync.status not in (CatalogueSync.Status.OK, CatalogueSync.Status.PARTIAL):
        return
    changed = changed_cves(sync)
    if not had_good_sync:
        # With no earlier sync every KEV entry looks "new"; alerting on all of
        # them would flood every customer, so the first sync only sets a baseline.
        logger.info("daily tasks: first catalogue sync; skipping alerts for %d changed CVE(s)", len(changed))
        return
    try:
        created = evaluate_alerts(changed)
    except Exception:
        logger.exception("daily tasks: exposure alerts failed for %d changed CVE(s)", len(changed))
        return
    logger.info("daily tasks: %d exposure alert(s) for %d changed CVE(s)", created, len(changed))


def _fail_own_sync(own: list[int], exc: Exception) -> None:
    """Mark the sync row this run created failed, if it is still ``running``."""
    try:
        message = f"{type(exc).__name__}: {exc}"[:1000]
        for row in CatalogueSync.objects.filter(pk__in=own, status=CatalogueSync.Status.RUNNING):
            _mark_failed(row, message)
    except Exception:
        logger.exception("daily tasks: could not mark the interrupted catalogue sync failed")


def _mark_failed(row: CatalogueSync, message: str) -> None:
    row.status = CatalogueSync.Status.FAILED
    row.finished_at = timezone.now()
    row.errors = {**(row.errors if isinstance(row.errors, dict) else {}), "daily": message}
    row.save(update_fields=["status", "finished_at", "errors"])


RETENTION_TASK = "data_retention"


def run_daily_retention(*, now: datetime | None = None) -> bool:
    """Apply the data retention policy once per UTC day; never raises.

    Runs inline: it is a handful of indexed, batched deletes. The claim row
    makes it happen once a day across every worker process.
    """
    from scanner.retention import apply_retention

    try:
        now = now or timezone.now()
        day = now.astimezone(dt_timezone.utc).date()
        with transaction.atomic():
            _, created = DailyTaskRun.objects.get_or_create(name=RETENTION_TASK, day=day)
        if not created:
            return False
        apply_retention(now=now)
        return True
    except Exception:
        logger.exception("daily tasks: data retention failed")
        return False
