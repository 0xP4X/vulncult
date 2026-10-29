from __future__ import annotations

import csv
import logging
from typing import Any

import requests
from django.core.management.base import BaseCommand, CommandError

from scanner.models import Advisory

logger = logging.getLogger(__name__)

EPSS_CSV_URL = "https://api.first.org/data/v1/epss"

class Command(BaseCommand):
    help = "Import FIRST EPSS exploit-prediction scores and store them on advisories."

    def add_arguments(self, parser):
        parser.add_argument(
            "--limit",
            type=int,
            default=0,
            help="Maximum advisories to score (0 means all imported advisories).",
        )
        parser.add_argument(
            "--input",
            type=str,
            default=None,
            help="Read a saved EPSS CSV instead of calling FIRST.",
        )
        parser.add_argument(
            "--dry-run",
            action="store_true",
            help="Parse and report without writing.",
        )

    def handle(self, *args, **options):
        cve_ids = list(
            Advisory.objects.values_list("cve_id", flat=True)
            if not options.get("input")
            else []
        )
        scores = self._load(options.get("input"), cve_ids)
        if not scores:
            raise CommandError("No EPSS scores loaded.")

        limit = max(0, int(options["limit"]))
        advisories = Advisory.objects.all()
        if limit:
            advisories = advisories[:limit]

        dry_run = options["dry_run"]
        matched = 0
        updated = 0

        for advisory in advisories.iterator():
            score_entry = scores.get(advisory.cve_id)
            if score_entry is None:
                continue
            matched += 1

            ep = str(score_entry.get("epss") or "0")
            percentile = str(score_entry.get("percentile") or "0")

            try:
                ep_value = float(ep)
            except ValueError:
                logger.warning("invalid EPSS %s for %s", ep, advisory.cve_id)
                continue
            try:
                percentile_value = float(percentile)
            except ValueError:
                percentile_value = None

            if dry_run:
                self.stdout.write(
                    f"DRY {advisory.cve_id} epss={ep_value:.4f} "
                    f"percentile={percentile_value if percentile_value is not None else '-'}"
                )
                continue

            from django.utils import timezone

            advisory.epss_score = str(ep_value)
            advisory.epss_percentile = str(percentile_value) if percentile_value is not None else None
            advisory.epss_source = "first-org"
            advisory.epss_fetched_at = timezone.now()
            advisory.save(
                update_fields=["epss_score", "epss_percentile", "epss_source", "epss_fetched_at"]
            )
            updated += 1

        self.stdout.write(
            self.style.SUCCESS(
                f"Loaded {len(scores)} EPSS scores; matched {matched}; "
                f"updated {updated}."
            )
        )

    def _load(
        self, input_path: str | None, cve_ids: list[str] | None = None
    ) -> dict[str, dict[str, Any]]:
        if input_path:
            try:
                with open(input_path, encoding="utf-8", newline="") as handle:
                    reader = csv.DictReader(handle)
                    return {row["cve"]: row for row in reader if row.get("cve")}
            except OSError as exc:
                raise CommandError(f"could not read EPSS input: {exc}") from exc

        scores: dict[str, dict[str, Any]] = {}
        cve_ids = cve_ids or []
        for offset in range(0, len(cve_ids), 100):
            batch = cve_ids[offset : offset + 100]
            try:
                response = requests.get(
                    EPSS_CSV_URL,
                    params={"cve": ",".join(batch), "limit": 100},
                    timeout=60,
                )
                response.raise_for_status()
                payload = response.json()
            except (requests.RequestException, ValueError) as exc:
                raise CommandError(f"FIRST EPSS fetch failed: {exc}") from exc

            rows = payload.get("data") if isinstance(payload, dict) else None
            if not isinstance(rows, list):
                raise CommandError("FIRST EPSS response did not contain a data array.")
            scores.update(
                {
                    str(row["cve"]): row
                    for row in rows
                    if isinstance(row, dict) and row.get("cve")
                }
            )
        return scores
