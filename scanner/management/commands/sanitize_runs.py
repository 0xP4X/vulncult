from __future__ import annotations

from django.core.management.base import BaseCommand

from scanner.models import Run
from verifier import sanitize_report


class Command(BaseCommand):
    help = "Redact stored cookies, tokens and body snippets from existing runs."

    def add_arguments(self, parser) -> None:
        parser.add_argument(
            "--dry-run",
            action="store_true",
            help="Report how many runs would change without writing.",
        )

    def handle(self, *args, **options) -> None:
        changed = 0
        scanned = 0
        for run in Run.objects.only("id", "report").iterator():
            scanned += 1
            report = run.report or {}
            sanitized = sanitize_report(report)
            if sanitized == report:
                continue
            changed += 1
            if not options["dry_run"]:
                Run.objects.filter(pk=run.pk).update(report=sanitized)

        action = "would sanitize" if options["dry_run"] else "sanitized"
        self.stdout.write(
            self.style.SUCCESS(f"scanned {scanned} runs; {action} {changed}")
        )
