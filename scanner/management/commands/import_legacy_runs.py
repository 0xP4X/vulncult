from __future__ import annotations

import json
from pathlib import Path

from django.conf import settings
from django.core.management.base import BaseCommand, CommandError

from scanner.models import Run
from verifier import sanitize_report


class Command(BaseCommand):
    help = "Import legacy runs stored in runs/runs.json into the database."

    def add_arguments(self, parser) -> None:
        parser.add_argument(
            "--path",
            default=str(Path(settings.RUNS_DIR) / "runs.json"),
            help="Path to the legacy JSON run store.",
        )
        parser.add_argument(
            "--limit",
            type=int,
            default=settings.MAX_RUNS,
            help="Maximum number of runs to keep after import.",
        )

    def handle(self, *args, **options) -> None:
        path = Path(options["path"])
        if not path.is_file():
            raise CommandError(f"legacy run store not found: {path}")
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise CommandError(f"could not read legacy run store: {exc}") from exc
        if not isinstance(data, list):
            raise CommandError("legacy run store must contain a JSON array")

        imported = 0
        skipped = 0
        for report in reversed(data):
            if not isinstance(report, dict) or not report.get("id"):
                skipped += 1
                continue
            run = Run.from_report(sanitize_report(report))
            if Run.objects.filter(id=run.id).exists():
                skipped += 1
                continue
            run.save()
            imported += 1

        keep = max(1, int(options["limit"]))
        stale_ids = list(Run.objects.order_by("-created_at").values_list("id", flat=True)[keep:])
        if stale_ids:
            Run.objects.filter(id__in=stale_ids).delete()
        self.stdout.write(
            self.style.SUCCESS(
                f"imported {imported} runs, skipped {skipped}, kept newest {keep}"
            )
        )
