"""FIRST EPSS feed parsing and storage (shared by the sync and import_epss)."""
from __future__ import annotations

import csv
import io

from django.utils import timezone

from scanner.models import Advisory
from scanner.vulns.store import Fetch

EPSS_URL = "https://epss.cyentia.com/epss_scores-current.csv.gz"


def parse_epss_csv(text: str) -> dict[str, dict]:
    """``{cve: row}`` from an EPSS CSV, skipping the leading ``#model_version`` line."""
    lines = (line for line in io.StringIO(text) if not line.startswith("#"))
    return {row["cve"]: row for row in csv.DictReader(lines) if row.get("cve")}


def epss_values(row: dict) -> tuple[float, float | None] | None:
    """``(score, percentile)`` from one EPSS row; None when the score is not a number."""
    try:
        score = float(str(row.get("epss") or "0"))
    except ValueError:
        return None
    try:
        percentile = float(str(row.get("percentile") or "0"))
    except ValueError:
        percentile = None
    return score, percentile


def sync_epss(fetch: Fetch) -> int:
    scores = parse_epss_csv(fetch(EPSS_URL, {}))
    now = timezone.now()
    changed: list[Advisory] = []
    for advisory in Advisory.objects.only("id", "cve_id").iterator():
        row = scores.get(advisory.cve_id)
        values = epss_values(row) if row else None
        if values is None:
            continue
        score, percentile = values
        advisory.epss_score = str(score)
        advisory.epss_percentile = str(percentile) if percentile is not None else ""
        advisory.epss_source = "first-org"
        advisory.epss_fetched_at = now
        changed.append(advisory)
    Advisory.objects.bulk_update(
        changed, ["epss_score", "epss_percentile", "epss_source", "epss_fetched_at"], batch_size=500
    )
    return len(changed)
