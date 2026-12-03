from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import requests
from django.core.management.base import BaseCommand, CommandError

from scanner.vulns.kev import KEV_URL, apply_kev_entry, kev_values, parse_kev


class Command(BaseCommand):
    help = "Import known-exploited CVE metadata from the CISA KEV catalog."

    def add_arguments(self, parser):
        parser.add_argument("--limit", type=int, default=150, help="Maximum KEV records to import.")
        parser.add_argument("--input", type=Path, help="Read a saved KEV JSON file instead of calling CISA.")
        parser.add_argument("--dry-run", action="store_true", help="Parse and report without writing.")

    def handle(self, *args, **options):
        data = self._load(options.get("input"))
        entries = parse_kev(data)
        if entries is None:
            raise CommandError("Expected a KEV response with a vulnerabilities array.")
        limit = max(0, int(options["limit"]))
        selected = entries[:limit] if limit else entries

        created = 0
        updated = 0
        for entry in selected:
            if options["dry_run"]:
                values = kev_values(entry)
                product = values["products"][0] if values["products"] else ""
                self.stdout.write(f"DRY {entry['cveID'].strip()} {product} {values['exploit_added']}")
                continue
            if apply_kev_entry(entry):
                created += 1
            else:
                updated += 1

        self.stdout.write(
            self.style.SUCCESS(
                f"KEV records: {len(entries)}; selected {len(selected)}; "
                f"created {created}; updated {updated}."
            )
        )

    @staticmethod
    def _load(path: Path | None) -> dict[str, Any]:
        if path:
            path = Path(path)
            if not path.is_file():
                raise CommandError(f"Input file not found: {path}")
            return json.loads(path.read_text(encoding="utf-8"))
        try:
            response = requests.get(KEV_URL, timeout=60)
        except requests.RequestException as exc:
            raise CommandError(f"CISA KEV request failed: {exc}") from exc
        if not response.ok:
            raise CommandError(f"CISA KEV returned HTTP {response.status_code}")
        try:
            return response.json()
        except ValueError as exc:
            raise CommandError("CISA KEV returned invalid JSON") from exc
