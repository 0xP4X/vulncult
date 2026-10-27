from __future__ import annotations

from datetime import timedelta

from django.conf import settings
from django.core.management.base import BaseCommand, CommandError
from django.utils import timezone

from scanner.models import PaymentEvent


class Command(BaseCommand):
    help = "Remove stored payment webhook payloads after the retention window."

    def add_arguments(self, parser):
        parser.add_argument(
            "--days",
            type=int,
            default=settings.PAYMENT_EVENT_RETENTION_DAYS,
            help="Retention window in days (default: VV_PAYMENT_EVENT_RETENTION_DAYS).",
        )
        parser.add_argument(
            "--dry-run",
            action="store_true",
            help="Report how many payloads would be removed without changing them.",
        )

    def handle(self, *args, **options):
        days = options["days"]
        if days < 1:
            raise CommandError("--days must be at least 1")
        cutoff = timezone.now() - timedelta(days=days)
        stale = PaymentEvent.objects.filter(received_at__lt=cutoff).exclude(payload={})
        count = stale.count()
        if options["dry_run"]:
            self.stdout.write(
                f"Would clear {count} payment payloads older than {cutoff.isoformat()}."
            )
            return
        updated = stale.update(payload={})
        self.stdout.write(
            self.style.SUCCESS(
                f"Cleared {updated} payment payloads older than {cutoff.isoformat()}."
            )
        )
