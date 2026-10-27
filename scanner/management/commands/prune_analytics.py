from __future__ import annotations

from datetime import timedelta

from django.conf import settings
from django.core.management.base import BaseCommand, CommandError
from django.utils import timezone

from scanner.models import TrafficEvent


class Command(BaseCommand):
    help = "Delete traffic events older than the configured analytics retention window."

    def add_arguments(self, parser):
        parser.add_argument(
            "--days",
            type=int,
            default=settings.ANALYTICS_RETENTION_DAYS,
            help="Retention window in days (default: VV_ANALYTICS_RETENTION_DAYS).",
        )
        parser.add_argument(
            "--dry-run",
            action="store_true",
            help="Report how many rows would be removed without deleting them.",
        )

    def handle(self, *args, **options):
        days = options["days"]
        if days < 1:
            raise CommandError("--days must be at least 1")
        cutoff = timezone.now() - timedelta(days=days)
        stale = TrafficEvent.objects.filter(created_at__lt=cutoff)
        count = stale.count()
        if options["dry_run"]:
            self.stdout.write(f"Would delete {count} traffic events older than {cutoff.isoformat()}.")
            return
        deleted, _ = stale.delete()
        self.stdout.write(
            self.style.SUCCESS(
                f"Deleted {deleted} traffic events older than {cutoff.isoformat()}."
            )
        )
