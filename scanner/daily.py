"""Once-a-day maintenance run by the worker process on each schedule poll.

The worker calls ``run_daily_tasks()`` every schedule poll (about once a
minute). The first call of each UTC day claims a ``DailyTaskRun`` row and runs
the vulnerability catalogue sync followed by exposure alerts, in a background
thread so scheduled scans keep being polled while the feeds download. The claim
row makes the run happen once a day across every worker process; a module lock
keeps at most one run in flight per process.
"""
from __future__ import annotations

import logging
import threading
from datetime import datetime, timezone as dt_timezone

from django.db import close_old_connections, connections, transaction
from django.utils import timezone

from scanner.models import CatalogueSync, DailyTaskRun
from scanner.vulns.alerts import evaluate_alerts
from scanner.vulns.sync import changed_cves, last_nvd_sync_start, sync_catalogue

logger = logging.getLogger(__name__)

TASK_NAME = "vuln_catalogue"
FULL_NVD_WEEKDAY = 6  # Sunday (UTC): re-read NVD in full so withdrawn ranges are pruned

_in_flight = threading.Lock()
_worker: threading.Thread | None = None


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
        day = (now or timezone.now()).astimezone(dt_timezone.utc).date()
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
    began = timezone.now()
    try:
        _catalogue_and_alerts(day)
    except Exception as exc:
        logger.exception("daily tasks: %s failed", TASK_NAME)
        _fail_running_syncs(began, exc)


def _catalogue_and_alerts(day) -> None:
    had_good_sync = CatalogueSync.latest_ok() is not None
    since = None if day.weekday() == FULL_NVD_WEEKDAY else last_nvd_sync_start()
    sync = sync_catalogue(since=since)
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


def _fail_running_syncs(since: datetime, exc: Exception) -> None:
    """Mark sync rows this run left at ``running`` as failed, with the error."""
    try:
        message = f"{type(exc).__name__}: {exc}"[:1000]
        for row in CatalogueSync.objects.filter(status=CatalogueSync.Status.RUNNING, started_at__gte=since):
            row.status = CatalogueSync.Status.FAILED
            row.finished_at = timezone.now()
            row.errors = {**(row.errors or {}), "daily": message}
            row.save(update_fields=["status", "finished_at", "errors"])
    except Exception:
        logger.exception("daily tasks: could not mark the interrupted catalogue sync failed")
