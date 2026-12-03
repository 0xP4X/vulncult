from __future__ import annotations

"""Scheduled/recurring scan management and dispatcher.

Schedules are claimed atomically (``select_for_update`` on ``claimed_at``) so
multiple uvicorn workers can poll safely without double-firing. Execution
reuses the existing ``AssessmentJob`` pipeline, so concurrency, entitlements
and webhook emission behave identically to ad-hoc assessments.
"""

import logging
from datetime import timedelta
from typing import Any

from django.conf import settings
from django.db import transaction
from django.utils import timezone

from scanner.jobs import start_assessment
from scanner.models import AssessmentJob, ScanSchedule

logger = logging.getLogger(__name__)

FREQUENCY_DELTAS = {
    ScanSchedule.Frequency.DAILY: timedelta(days=1),
    ScanSchedule.Frequency.WEEKLY: timedelta(weeks=1),
    ScanSchedule.Frequency.MONTHLY: timedelta(days=30),
}

# Safety net: if a worker dies mid-claim, allow another worker to take over
# after this long.
CLAIM_STALE_SECONDS = 900


def next_run_at(frequency: str, from_time: Any | None = None):
    delta = FREQUENCY_DELTAS.get(frequency, timedelta(days=1))
    return (from_time or timezone.now()) + delta


def create_schedule(
    owner,
    target: str,
    *,
    frequency: str,
    profile: str = "full",
    modules: list[str] | None = None,
    path: str = "/",
    authorized: bool = False,
    authorization_reference: str = "",
    authorization_contact: str = "",
) -> ScanSchedule:
    return ScanSchedule.objects.create(
        owner=owner,
        target=target,
        profile=profile,
        modules=list(modules or []),
        path=path,
        frequency=frequency,
        status=ScanSchedule.Status.ACTIVE,
        next_run_at=next_run_at(frequency),
    )


def update_schedule(schedule: ScanSchedule, **fields: Any) -> ScanSchedule:
    allowed = {"target", "profile", "modules", "path", "frequency", "status"}
    for key, value in fields.items():
        if key in allowed:
            setattr(schedule, key, value)
    if fields.get("status") == ScanSchedule.Status.ACTIVE:
        # Reactivation re-arms the timer; pause keeps the remaining time.
        schedule.next_run_at = next_run_at(schedule.frequency)
    schedule.save()
    return schedule


def _payload_for(schedule: ScanSchedule) -> dict[str, Any]:
    return {
        "path": schedule.path or "/",
        "probe_path": schedule.path or "/",
        "authorized": True,
        "authorization_reference": f"schedule-{schedule.id}",
        "authorization_contact": getattr(schedule.owner, "email", "") or "",
        "scope": settings.VERIFIER_SCOPE,
    }


MAX_TRANSIENT_RETRIES = 6  # retried after 2, 4, 8, 16, 32 hours, then paused


def _release(schedule: ScanSchedule, **fields) -> None:
    ScanSchedule.objects.filter(pk=schedule.pk).update(claimed_at=None, claimed_by="", **fields)


def _programme_check_failed(schedule: ScanSchedule) -> bool:
    """For compliance-programme schedules, re-verify domain ownership first.

    A definite failure pauses the schedule instead of scanning a domain the
    institution may no longer control. Network trouble is retried with backoff
    and pauses only if it persists. A compliance schedule whose programme link
    is gone fails closed.
    """
    from scanner import domain_verification
    from scanner.models import ProgrammeAsset

    link = ProgrammeAsset.objects.select_related("asset").filter(schedule=schedule).first()
    if link is None:
        if not schedule.compliance:
            return False
        _release(schedule, status=ScanSchedule.Status.PAUSED, last_error="No longer part of a compliance programme.")
        return True
    result = domain_verification.verify(link.asset)
    if result.ok:
        return False
    retries = schedule.verification_retries + 1
    if result.transient and retries < MAX_TRANSIENT_RETRIES:
        _release(
            schedule,
            verification_retries=retries,
            next_run_at=timezone.now() + timedelta(hours=2**retries),
            last_error=f"Ownership check could not complete; retrying: {result.detail}"[:1000],
        )
        return True
    _release(
        schedule,
        status=ScanSchedule.Status.PAUSED,
        verification_retries=0,
        last_error=f"Domain verification failed: {result.detail}"[:1000],
    )
    return True


def execute_schedule(schedule: ScanSchedule) -> AssessmentJob | None:
    """Enqueue an assessment for a claimed schedule. Caller must have claimed it."""
    if _programme_check_failed(schedule):
        return None
    job = AssessmentJob.objects.create(
        owner=schedule.owner,
        target=schedule.target,
        profile=schedule.profile,
        modules=list(schedule.modules or []),
        payload=_payload_for(schedule),
        status=AssessmentJob.Status.QUEUED,
        stage="Scheduled scan queued",
    )
    now = timezone.now()
    ScanSchedule.objects.filter(pk=schedule.pk).update(
        last_run_at=now,
        run_count=schedule.run_count + 1,
        next_run_at=next_run_at(schedule.frequency, now),
        last_error="",
        verification_retries=0,
        claimed_at=None,
        claimed_by="",
    )
    from scanner.audit import log_audit

    log_audit(
        "scan_executed",
        resource_type="scan_schedule",
        resource_id=str(schedule.pk),
        actor=schedule.owner,
        metadata={"job_id": str(job.pk), "target": schedule.target},
    )
    start_assessment(str(job.pk))
    return job


def claim_due_schedule(schedule_id) -> ScanSchedule | None:
    """Atomically claim a due schedule. Returns the claimed row, or None."""
    now = timezone.now()
    stale_cutoff = now - timedelta(seconds=CLAIM_STALE_SECONDS)
    with transaction.atomic():
        schedules = list(
            ScanSchedule.objects.select_for_update().filter(pk=schedule_id)[:1]
        )
        if not schedules:
            return None
        schedule = schedules[0]
        if schedule.status != ScanSchedule.Status.ACTIVE:
            return None
        if schedule.next_run_at > now:
            return None
        if schedule.claimed_at is not None and schedule.claimed_at > stale_cutoff:
            return None
        schedule.claimed_at = now
        schedule.claimed_by = f"worker-{settings.SURFACE}-{schedule.pk}"
        schedule.save(update_fields=["claimed_at", "claimed_by"])
        return schedule


def release_claim(schedule: ScanSchedule, *, error: str = "") -> None:
    ScanSchedule.objects.filter(pk=schedule.pk).update(claimed_at=None, claimed_by="")


def process_due_schedules(*, limit: int = 4) -> int:
    """Poll due schedules, claim and execute them. Safe to call from any worker."""
    now = timezone.now()
    due_ids = list(
        ScanSchedule.objects.filter(
            status=ScanSchedule.Status.ACTIVE,
            next_run_at__lte=now,
        )
        .filter(
            # Unclaimed, or a claim that has gone stale (worker died)
            claimed_at__isnull=True
        )
        .order_by("next_run_at")
        .values_list("id", flat=True)[: max(1, limit) * 2]
    )
    executed = 0
    for schedule_id in due_ids:
        if executed >= limit:
            break
        schedule = claim_due_schedule(schedule_id)
        if schedule is None:
            continue
        try:
            if execute_schedule(schedule) is not None:
                executed += 1
        except Exception:
            logger.exception("scheduled scan %s failed to enqueue", schedule.id)
            ScanSchedule.objects.filter(pk=schedule.pk).update(
                claimed_at=None,
                claimed_by="",
                last_error="failed to enqueue scheduled assessment",
            )
    return executed
