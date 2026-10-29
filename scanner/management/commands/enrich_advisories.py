from __future__ import annotations

import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any, Iterable

import requests
from django.core.management.base import BaseCommand
from django.db.models import Q

from scanner.cveorg import fetch_cve_record, parse_cve_record
from scanner.models import Advisory


def _merge_unique(current: Iterable[Any], incoming: Iterable[Any]) -> list[Any]:
    merged = list(current or [])
    for item in incoming:
        if item not in merged:
            merged.append(item)
    return merged


def _merge_references(
    current: Iterable[dict[str, Any]], incoming: Iterable[dict[str, Any]]
) -> list[dict[str, Any]]:
    merged = list(current or [])
    seen = {str(item.get("url")) for item in merged if isinstance(item, dict)}
    for item in incoming:
        url = str(item.get("url") or "")
        if url and url not in seen:
            merged.append(item)
            seen.add(url)
    return merged


class Command(BaseCommand):
    help = "Enrich imported advisories with CVE.org descriptions, CVSS and product ranges."

    def add_arguments(self, parser):
        parser.add_argument("--limit", type=int, default=50, help="Maximum advisories to enrich.")
        parser.add_argument(
            "--cve",
            action="append",
            default=[],
            help="Enrich a specific CVE ID. Repeat for multiple records.",
        )
        parser.add_argument(
            "--missing-only",
            action="store_true",
            help="Only enrich records without a CVSS score or severity.",
        )
        parser.add_argument("--delay", type=float, default=0.1, help="Delay between requests.")
        parser.add_argument(
            "--workers",
            type=int,
            default=1,
            help="Parallel CVE.org fetches. Database writes stay serialized.",
        )
        parser.add_argument("--dry-run", action="store_true", help="Fetch and report without writing.")

    def handle(self, *args, **options):
        queryset = Advisory.objects.all().order_by("-published", "cve_id")
        cve_ids = [value.strip() for value in options["cve"] if value.strip()]
        if cve_ids:
            queryset = queryset.filter(cve_id__in=cve_ids)
        elif options["missing_only"]:
            queryset = queryset.filter(Q(severity="unknown") | Q(cvss_score__isnull=True))
        limit = max(0, int(options["limit"]))
        selected = list(queryset[:limit] if limit else queryset)

        enriched = 0
        missing = 0
        failed = 0
        delay = max(0, float(options["delay"]))
        workers = max(1, min(int(options["workers"]), 16))

        def fetch(advisory: Advisory):
            payload = fetch_cve_record(advisory.cve_id)
            if payload is None:
                return None
            return parse_cve_record(payload)

        if workers == 1:
            for advisory in selected:
                try:
                    values = fetch(advisory)
                    if values is None:
                        missing += 1
                        continue
                    if options["dry_run"]:
                        self.stdout.write(
                            f"DRY {advisory.cve_id} {values['severity']} "
                            f"{values['cvss_score']} {', '.join(values['products'])}"
                        )
                        enriched += 1
                        time.sleep(delay)
                        continue
                    self._apply(advisory, values)
                    enriched += 1
                    time.sleep(delay)
                except (requests.RequestException, ValueError) as exc:
                    failed += 1
                    self.stderr.write(f"FAIL {advisory.cve_id}: {exc}")
        else:
            with ThreadPoolExecutor(max_workers=workers) as pool:
                futures = {
                    pool.submit(fetch, advisory): advisory for advisory in selected
                }
                for future in as_completed(futures):
                    advisory = futures[future]
                    try:
                        values = future.result()
                        if values is None:
                            missing += 1
                            continue
                        if options["dry_run"]:
                            self.stdout.write(
                                f"DRY {advisory.cve_id} {values['severity']} "
                                f"{values['cvss_score']} {', '.join(values['products'])}"
                            )
                            enriched += 1
                            continue
                        self._apply(advisory, values)
                        enriched += 1
                    except (requests.RequestException, ValueError) as exc:
                        failed += 1
                        self.stderr.write(f"FAIL {advisory.cve_id}: {exc}")

        suffix = " (dry run)" if options["dry_run"] else ""
        self.stdout.write(
            self.style.SUCCESS(
                f"Selected {len(selected)}; enriched {enriched}; "
                f"missing {missing}; failed {failed}{suffix}."
            )
        )

    @staticmethod
    def _apply(advisory: Advisory, values: dict[str, Any]) -> None:
        if values["title"] and not advisory.title:
            advisory.title = values["title"]
        if values["description"] and not advisory.description:
            advisory.description = values["description"]
        if values["published"] and (
            advisory.published is None or advisory.source == "cisa-kev"
        ):
            advisory.published = values["published"]
        if values["modified"]:
            advisory.modified = values["modified"]
        if values["severity"] != "unknown":
            advisory.severity = values["severity"]
            advisory.cvss_score = str(values["cvss_score"]) if values["cvss_score"] is not None else None
            advisory.cvss_vector = values["cvss_vector"]
        advisory.cwe_ids = _merge_unique(advisory.cwe_ids, values["cwe_ids"])
        advisory.references = _merge_references(advisory.references, values["references"])
        advisory.products = _merge_unique(advisory.products, values["products"])
        advisory.affected = _merge_unique(advisory.affected, values["affected"])
        advisory.fixed_versions = _merge_unique(
            advisory.fixed_versions, values["fixed_versions"]
        )
        advisory.save()
