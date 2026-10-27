from __future__ import annotations

from django.core.management.base import BaseCommand

from scanner.models import Run
from scanner.services import sync_run_details


class Command(BaseCommand):
    help = "Rebuild normalized CheckResult and Finding rows for saved runs."

    def add_arguments(self, parser):
        parser.add_argument("--run", dest="run_id", help="Only backfill one run ID.")

    def handle(self, *args, **options):
        queryset = Run.objects.all()
        if options.get("run_id"):
            queryset = queryset.filter(pk=options["run_id"])
        count = 0
        for run in queryset.iterator():
            sync_run_details(run)
            count += 1
        self.stdout.write(f"Rebuilt normalized details for {count} run(s).")
