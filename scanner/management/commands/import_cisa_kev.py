from __future__ import annotations

import json
from datetime import date, datetime, time, timezone as datetime_timezone
from pathlib import Path
from typing import Any

import requests
from django.core.management.base import BaseCommand, CommandError
from django.utils import timezone

from scanner.models import Advisory

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
CATALOG_URL = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"


def _date(value: object) -> date | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        return date.fromisoformat(value)
    except ValueError:
        return None


def _timestamp(value: date | None):
    if value is None:
        return None
    return timezone.make_aware(datetime.combine(value, time.min), datetime_timezone.utc)


def _merge_unique(current: list[Any], incoming: list[Any]) -> list[Any]:
    merged = list(current or [])
    for item in incoming:
        if item not in merged:
            merged.append(item)
    return merged


class Command(BaseCommand):
    help = "Import known-exploited CVE metadata from the CISA KEV catalog."

    def add_arguments(self, parser):
        parser.add_argument("--limit", type=int, default=150, help="Maximum KEV records to import.")
        parser.add_argument("--input", type=Path, help="Read a saved KEV JSON file instead of calling CISA.")
        parser.add_argument("--dry-run", action="store_true", help="Parse and report without writing.")

    def handle(self, *args, **options):
        data = self._load(options.get("input"))
        vulnerabilities = data.get("vulnerabilities") if isinstance(data, dict) else None
        if not isinstance(vulnerabilities, list):
            raise CommandError("Expected a KEV response with a vulnerabilities array.")
        entries = [entry for entry in vulnerabilities if entry.get("cveID", "").startswith("CVE-")]
        entries.sort(key=lambda entry: str(entry.get("dateAdded") or ""), reverse=True)
        limit = max(0, int(options["limit"]))
        selected = entries[:limit] if limit else entries

        created = 0
        updated = 0
        for entry in selected:
            cve_id = str(entry["cveID"]).strip()
            added = _date(entry.get("dateAdded"))
            due = _date(entry.get("dueDate"))
            product = f"{entry.get('vendorProject', '').strip()}: {entry.get('product', '').strip()}".strip(": ")
            affected = [
                {
                    "vendor": str(entry.get("vendorProject") or ""),
                    "product": str(entry.get("product") or ""),
                    "source": "cisa-kev",
                }
            ]
            references = [
                {"url": f"https://nvd.nist.gov/vuln/detail/{cve_id}", "source": "nvd"},
                {"url": CATALOG_URL, "source": "cisa-kev"},
            ]
            values = {
                "title": str(entry.get("vulnerabilityName") or cve_id),
                "description": str(entry.get("shortDescription") or ""),
                "published": _timestamp(added),
                "modified": _timestamp(added),
                "products": [product] if product else [],
                "affected": affected,
                "references": references,
                "known_exploited": True,
                "known_ransomware": str(entry.get("knownRansomwareCampaignUse") or "").lower() == "known",
                "exploit_added": added,
                "kev_due_date": due,
                "required_action": str(entry.get("requiredAction") or ""),
                "notes": str(entry.get("notes") or ""),
                "source": "cisa-kev",
                "source_url": CATALOG_URL,
            }

            if options["dry_run"]:
                self.stdout.write(f"DRY {cve_id} {product} {added}")
                continue

            advisory = Advisory.objects.filter(cve_id=cve_id).first()
            if advisory is None:
                Advisory.objects.create(cve_id=cve_id, **values)
                created += 1
                continue

            for field in (
                "known_exploited",
                "known_ransomware",
                "exploit_added",
                "kev_due_date",
                "required_action",
            ):
                setattr(advisory, field, values[field])
            if not advisory.description:
                advisory.description = values["description"]
            if not advisory.published:
                advisory.published = values["published"]
            advisory.products = _merge_unique(advisory.products, values["products"])
            advisory.affected = _merge_unique(advisory.affected, values["affected"])
            advisory.references = _merge_unique(advisory.references, values["references"])
            if values["notes"]:
                lines = [line for line in advisory.notes.splitlines() if line]
                if values["notes"] not in lines:
                    lines.append(values["notes"])
                advisory.notes = "\n".join(lines)
            advisory.save()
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
