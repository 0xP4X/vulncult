from __future__ import annotations

"""Deliver pending customer webhook notifications.

Signs each payload with HMAC-SHA256 using the subscription secret, sends it over
HTTP POST, and retries failures with exponential backoff up to the configured
attempt cap.
"""

import json
import logging
import time
from datetime import timedelta

import requests
from django.core.management.base import BaseCommand
from django.utils import timezone

from scanner.models import WebhookDelivery
from scanner.webhook_security import UnsafeUrlError, validate_webhook_url

logger = logging.getLogger(__name__)

# Exponential backoff: attempt 1 retries after 10s, attempt 2 after 20s, etc.
BACKOFF_BASE_SECONDS = 10


class Command(BaseCommand):
    help = "Process pending webhook deliveries with retry and backoff."

    def add_arguments(self, parser):
        parser.add_argument(
            "--limit",
            type=int,
            default=100,
            help="Maximum deliveries to process in this pass.",
        )
        parser.add_argument(
            "--watch",
            action="store_true",
            help="Keep polling for due deliveries instead of exiting after one pass.",
        )
        parser.add_argument(
            "--interval",
            type=int,
            default=15,
            help="Seconds between polls when --watch is set.",
        )

    def handle(self, *args, **options):
        interval = max(5, int(options["interval"]))
        while True:
            processed, delivered, failed = self._pass(max(1, int(options["limit"])))
            if processed:
                self.stdout.write(
                    self.style.SUCCESS(
                        f"Processed {processed}: delivered={delivered}, failed={failed}."
                    )
                )
            if not options["watch"]:
                return
            time.sleep(interval)

    def _pass(self, limit: int) -> tuple[int, int, int]:
        due = WebhookDelivery.objects.filter(
            status=WebhookDelivery.Status.PENDING,
            next_attempt_at__lte=timezone.now(),
        ).order_by("next_attempt_at", "id")[:limit]

        processed = delivered = failed = 0
        for delivery in due.iterator():
            processed += 1
            if self._deliver(delivery):
                delivered += 1
            else:
                failed += 1
        return processed, delivered, failed

    def _deliver(self, delivery: WebhookDelivery) -> bool:
        attempt = delivery.attempt + 1
        # Re-validate at delivery time: subscription URLs may have been edited
        # since creation, and DNS may have been rebound to a private address.
        try:
            validate_webhook_url(delivery.url)
        except UnsafeUrlError as exc:
            delivery.status = WebhookDelivery.Status.FAILED
            delivery.attempt = attempt
            delivery.last_response = f"unsafe webhook target: {exc}"
            delivery.next_attempt_at = None
            delivery.save(update_fields=["status", "attempt", "last_response", "next_attempt_at"])
            logger.warning("webhook %s refused unsafe url: %s", delivery.id, exc)
            return False

        body = json.dumps(delivery.payload, separators=(",", ":"), sort_keys=True)
        headers = {
            "Content-Type": "application/json",
            "X-VulnCult-Signature-256": f"sha256={delivery.sign_payload()}",
            "X-VulnCult-Event": delivery.event_type,
            "X-VulnCult-Delivery": str(delivery.id),
        }

        try:
            response = requests.post(delivery.url, data=body, headers=headers, timeout=15)
            status_code = response.status_code
            delivery.last_response = response.text[:500]
        except requests.RequestException as exc:
            logger.warning("webhook delivery %s failed: %s", delivery.id, exc)
            self._schedule_retry(delivery, attempt, None, str(exc)[:500])
            return False

        if 200 <= status_code < 300:
            delivery.status = WebhookDelivery.Status.DELIVERED
            delivery.attempt = attempt
            delivery.last_status_code = status_code
            delivery.delivered_at = timezone.now()
            delivery.next_attempt_at = None
            delivery.save(
                update_fields=[
                    "status",
                    "attempt",
                    "last_status_code",
                    "last_response",
                    "delivered_at",
                    "next_attempt_at",
                ]
            )
            delivery.subscription.last_delivered_at = timezone.now()
            delivery.subscription.save(update_fields=["last_delivered_at"])
            return True

        self._schedule_retry(delivery, attempt, status_code, delivery.last_response)
        return False

    def _schedule_retry(
        self, delivery: WebhookDelivery, attempt: int, status_code: int | None, body: str
    ) -> None:
        exhausted = attempt >= delivery.subscription.max_delivery_attempts
        delivery.status = (
            WebhookDelivery.Status.FAILED
            if exhausted
            else WebhookDelivery.Status.PENDING
        )
        delivery.attempt = attempt
        delivery.last_status_code = status_code
        delivery.last_response = body
        delivery.next_attempt_at = (
            None
            if exhausted
            else timezone.now() + timedelta(seconds=BACKOFF_BASE_SECONDS * 2 ** (attempt - 1))
        )
        delivery.save(
            update_fields=[
                "status",
                "attempt",
                "last_status_code",
                "last_response",
                "next_attempt_at",
            ]
        )
