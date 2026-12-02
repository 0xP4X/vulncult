from __future__ import annotations

import logging
import threading
from datetime import timedelta
from typing import Any

from django.conf import settings
from django.db import close_old_connections, transaction
from django.utils import timezone

from scanner.entitlements import has_full_report
from scanner.models import AssessmentJob
from scanner.orchestrator import build_orchestration
from scanner.services import save_run, scan_semaphore
from scanner.webhooks import emit_run_completed, emit_run_failed
from verifier import ScopeError, run_verification

logger = logging.getLogger(__name__)


def start_assessment(job_id: str) -> None:
    if not getattr(settings, "ASSESSMENT_AUTOSTART", True):
        return
    thread = threading.Thread(
        target=run_assessment_job,
        args=(str(job_id),),
        name=f"assessment-{job_id}",
        daemon=True,
    )
    thread.start()


def _update(job_id: str, **fields: Any) -> None:
    AssessmentJob.objects.filter(pk=job_id, status=AssessmentJob.Status.RUNNING).update(**fields)


def _fail(job_id: str, message: str) -> None:
    # Only update if still RUNNING; if already FAILED (cancelled), don't overwrite
    AssessmentJob.objects.filter(pk=job_id, status=AssessmentJob.Status.RUNNING).update(
        status=AssessmentJob.Status.FAILED,
        stage="Failed",
        error=message,
        finished_at=timezone.now(),
    )


def run_assessment_job(job_id: str) -> None:
    now = timezone.now()
    claimed = AssessmentJob.objects.filter(
        pk=job_id,
        status=AssessmentJob.Status.QUEUED,
    ).update(
        status=AssessmentJob.Status.RUNNING,
        stage="Starting",
        progress=5,
        started_at=now,
        error="",
    )
    if not claimed:
        return

    job = AssessmentJob.objects.filter(pk=job_id).first()
    if job is None:
        return

    acquired = False
    try:
        payload = job.payload or {}
        _update(job_id, stage="Validating scope", progress=15)
        if not has_full_report(job.owner):
            _fail(job_id, "an active subscription is required to run this assessment")
            return
        if not scan_semaphore.acquire(blocking=False):
            _update(job_id, stage="Waiting for scanner capacity", progress=20)
            if not scan_semaphore.acquire(timeout=max(1, settings.SCAN_SEMAPHORE_TIMEOUT)):
                _fail(job_id, "scanner capacity was not available; retry the assessment")
                return
        acquired = True
        _update(job_id, stage="Running checks", progress=35)
        total = max(1, len(job.module_ids))
        seen: list[str] = []

        def on_module(module_id: str) -> None:
            # Called as each module starts: the ones before it have finished.
            seen.append(module_id)
            done = len(seen) - 1
            _update(
                job_id,
                current_module=module_id[:64],
                modules_completed=done,
                completed_modules=seen[:-1],
                progress=min(84, 35 + int(50 * done / total)),
            )

        result = run_verification(
            job.target,
            path=str(payload.get("path") or "/"),
            probe_path=str(payload.get("probe_path") or payload.get("path") or "/"),
            authorized=bool(payload.get("authorized")),
            authorization_reference=str(payload.get("authorization_reference") or ""),
            enable_lab_proof=False,
            scope=str(payload.get("scope") or settings.VERIFIER_SCOPE),
            profile=job.profile,
            modules=list(job.modules or []) or None,
            on_module=on_module,
        )
        result["authorization"] = {
            "attested": True,
            "reference": str(payload.get("authorization_reference") or "")[:200],
            "contact": str(payload.get("authorization_contact") or "")[:200],
            "attested_at": timezone.now().isoformat(timespec="seconds"),
            "policy_version": settings.LEGAL_VERSION,
        }
        result["orchestration"] = build_orchestration(result)
        _update(
            job_id,
            stage="Saving report",
            progress=85,
            modules_completed=total,
            completed_modules=list(seen),
            current_module="",
        )
        # Check if job was cancelled before saving
        job = AssessmentJob.objects.filter(pk=job_id).first()
        if job is None or job.status != AssessmentJob.Status.RUNNING:
            return  # Job was cancelled or deleted
        saved = save_run(result, owner=job.owner)
        AssessmentJob.objects.filter(pk=job_id, status=AssessmentJob.Status.RUNNING).update(
            status=AssessmentJob.Status.SUCCEEDED,
            stage="Complete",
            progress=100,
            run=saved,
            finished_at=timezone.now(),
        )
        if job.owner_id:
            emit_run_completed(run=saved, customer_id=job.owner_id)
    except ScopeError as exc:
        _fail(job_id, str(exc))
        if job.owner_id:
            emit_run_failed(job=job, customer_id=job.owner_id)
    except ValueError as exc:
        _fail(job_id, str(exc))
        if job.owner_id:
            emit_run_failed(job=job, customer_id=job.owner_id)
    except Exception:
        logger.exception("assessment job %s failed", job_id)
        _fail(job_id, "assessment failed; see server logs")
        if job.owner_id:
            emit_run_failed(job=job, customer_id=job.owner_id)
    finally:
        if acquired:
            scan_semaphore.release()
        close_old_connections()


def process_queued_jobs(*, limit: int = 4) -> int:
    stale_before = timezone.now() - timedelta(
        seconds=max(60, int(getattr(settings, "ASSESSMENT_JOB_TIMEOUT", 900)))
    )
    with transaction.atomic():
        AssessmentJob.objects.filter(
            status=AssessmentJob.Status.RUNNING,
            started_at__lt=stale_before,
        ).update(
            status=AssessmentJob.Status.QUEUED,
            stage="Requeued after interruption",
            progress=0,
            started_at=None,
        )
    ids = list(
        AssessmentJob.objects.filter(status=AssessmentJob.Status.QUEUED)
        .order_by("created_at")
        .values_list("id", flat=True)[: max(1, limit)]
    )
    for job_id in ids:
        run_assessment_job(str(job_id))
    return len(ids)
