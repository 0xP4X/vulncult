from __future__ import annotations

"""Webhook event emission and delivery queueing."""

import logging

from django.utils import timezone

from scanner.models import AssessmentJob, ExposureAlert, Run, WebhookDelivery, WebhookSubscription

logger = logging.getLogger(__name__)


def _emit(event_type: str, payload: dict, customer_id) -> None:
    """Queue a delivery for every active subscription matching the event type."""
    if not customer_id:
        return
    subscriptions = WebhookSubscription.objects.filter(
        customer_id=customer_id,
        event_type=event_type,
        is_active=True,
    )
    delivery_payload = {
        "event": event_type,
        "generated_at": timezone.now().isoformat(timespec="seconds"),
        "data": payload,
    }
    now = timezone.now()
    WebhookDelivery.objects.bulk_create(
        [
            WebhookDelivery(
                subscription=subscription,
                event_type=event_type,
                payload=delivery_payload,
                url=subscription.url,
                status=WebhookDelivery.Status.PENDING,
                next_attempt_at=now,
            )
            for subscription in subscriptions
        ]
    )


def emit_run_completed(*, run: Run, customer_id) -> None:
    _emit(
        "assessment_completed",
        {
            "run": {
                "id": run.id,
                "target": run.target,
                "risk": run.risk,
                "headline": run.headline,
                "findings": run.findings,
                "created_at": run.created_at.isoformat(),
                "report_version": run.report_version,
            },
        },
        customer_id,
    )


def emit_run_failed(*, job: AssessmentJob, customer_id) -> None:
    _emit(
        "assessment_failed",
        {
            "job_id": str(job.id),
            "target": job.target,
            "stage": job.stage,
            "error": job.error,
        },
        customer_id,
    )


def emit_key_quota_exhausted(*, customer_id) -> None:
    _emit(
        "key_quota_exhausted",
        {"quota": {"scope": "assess", "month": timezone.now().strftime("%Y-%m")}},
        customer_id,
    )


def emit_vulnerability_alert(*, alert: ExposureAlert, product: str = "", detected_version: str = "",
                             fixed_version: str = "") -> None:
    """Notify the alert owner's webhooks that a scanned site may run newly exploited software."""
    advisory = alert.advisory
    _emit(
        WebhookSubscription.EventType.VULNERABILITY_ALERT.value,
        {
            "alert": {
                "id": alert.id,
                "cve_id": advisory.cve_id,
                "title": advisory.title,
                "hostname": alert.hostname,
                "reason": alert.reason,
                "known_exploited": advisory.known_exploited,
                "epss": advisory.epss_score or None,
                "product": product,
                "detected_version": detected_version,
                "fixed_version": fixed_version,
                "run_id": alert.run_id,
                "created_at": alert.created_at.isoformat(),
            },
        },
        alert.owner_id,
    )
