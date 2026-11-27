from __future__ import annotations

import json
import os
import time
from pathlib import Path
from typing import Any

import requests
from django.core.management.base import BaseCommand, CommandError

from scanner.models import Advisory
from scanner.nvd import parse_cve

NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
PRESETS = {
    "common": [
        "cpe:2.3:a:apache:http_server",
        "cpe:2.3:a:nginx:nginx",
        "cpe:2.3:a:openssl:openssl",
        "cpe:2.3:a:wordpress:wordpress",
        "cpe:2.3:a:drupal:drupal",
        "cpe:2.3:a:joomla:joomla",
        "cpe:2.3:a:djangoproject:django",
        "cpe:2.3:a:php:php",
        "cpe:2.3:a:apache:tomcat",
        "cpe:2.3:a:apache:log4j",
    ],
    "web": [
        "cpe:2.3:a:apache:http_server",
        "cpe:2.3:a:nginx:nginx",
        "cpe:2.3:a:wordpress:wordpress",
        "cpe:2.3:a:drupal:drupal",
        "cpe:2.3:a:joomla:joomla",
        "cpe:2.3:a:djangoproject:django",
    ],
    "runtimes": [
        "cpe:2.3:a:php:php",
        "cpe:2.3:a:openssl:openssl",
        "cpe:2.3:a:djangoproject:django",
        "cpe:2.3:a:apache:tomcat",
        "cpe:2.3:a:apache:log4j",
    ],
}


def _coerce_floats_to_strings(value: Any) -> Any:
    """Recursively convert all float values to strings for database parameter compatibility."""
    if isinstance(value, float):
        return str(value)
    if isinstance(value, dict):
        return {k: _coerce_floats_to_strings(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_coerce_floats_to_strings(v) for v in value]
    return value


def _normalize_entry(entry: dict[str, Any]) -> dict[str, Any]:
    """Prepare a parsed NVD entry for database parameter compatibility."""
    normalized = dict(entry)
    if isinstance(normalized.get("cvss_score"), float):
        normalized["cvss_score"] = str(normalized["cvss_score"])
    # Recursively coerce floats in the raw JSON (and any other nested structures)
    normalized = _coerce_floats_to_strings(normalized)
    return normalized


def _merge_unique(current: list[Any], incoming: list[Any]) -> list[Any]:
    merged = list(current or [])
    for item in incoming:
        if item not in merged:
            merged.append(item)
    return merged


class Command(BaseCommand):
    help = "Import vendor-neutral CVE metadata from NVD or a saved NVD JSON response."

    def add_arguments(self, parser):
        parser.add_argument("--limit", type=int, default=100, help="Maximum CVEs to import.")
        parser.add_argument("--start", type=int, default=0, help="Offset after newest-first sorting.")
        parser.add_argument("--input", type=Path, help="Read a saved NVD JSON response instead of calling the API.")
        parser.add_argument("--api-key", default=os.environ.get("NVD_API_KEY", ""), help="NVD API key.")
        parser.add_argument("--cpe", action="append", default=[], help="Product CPE prefix (repeatable).")
        parser.add_argument("--keyword", action="append", default=[], help="NVD keyword search (repeatable).")
        parser.add_argument("--cve", action="append", default=[], help="Exact CVE ID (repeatable).")
        parser.add_argument("--preset", choices=sorted(PRESETS), help="Common cross-product selector set.")
        parser.add_argument(
            "--per-selector",
            type=int,
            default=50,
            help="Maximum records fetched for each CPE or keyword selector.",
        )
        parser.add_argument("--dry-run", action="store_true", help="Parse and report without writing.")

    def handle(self, *args, **options):
        limit = max(1, int(options["limit"]))
        start = max(0, int(options["start"]))
        items = self._load(options)
        if not items:
            raise CommandError("No CVE records matched the request.")
        parsed = [entry for entry in (parse_cve(item) for item in items) if entry]
        deduplicated = {entry["cve_id"]: entry for entry in parsed}
        ordered = sorted(deduplicated.values(), key=lambda entry: entry["published"] or 0, reverse=True)
        selected = ordered[start : start + limit]
        if not selected:
            raise CommandError("No CVE records matched the selection window.")

        created = 0
        updated = 0
        for entry in selected:
            if options["dry_run"]:
                self.stdout.write(f"DRY {entry['cve_id']} {entry['severity']} {entry['title']}")
                continue
            entry = _normalize_entry(entry)
            advisory = Advisory.objects.filter(cve_id=entry["cve_id"]).first()
            if advisory is None:
                Advisory.objects.create(**entry)
                created += 1
                continue

            for key, value in entry.items():
                if key in {"products", "affected", "references"}:
                    setattr(advisory, key, _merge_unique(getattr(advisory, key), value))
                elif key == "known_exploited":
                    advisory.known_exploited = advisory.known_exploited or bool(value)
                elif key in {"title", "description"} and getattr(advisory, key):
                    continue
                else:
                    setattr(advisory, key, value)
            advisory.save()
            updated += 1

        self.stdout.write(
            self.style.SUCCESS(
                f"Parsed {len(ordered)} unique CVEs; selected {len(selected)}; "
                f"created {created}; updated {updated}."
            )
        )

    def _selectors(self, options: dict[str, Any]) -> list[dict[str, str]]:
        selectors: list[dict[str, str]] = []
        for cve_id in options.get("cve") or []:
            selectors.append({"cveId": str(cve_id).strip()})
        cpes = list(options.get("cpe") or [])
        if options.get("preset"):
            cpes.extend(PRESETS[str(options["preset"])])
        for cpe in cpes:
            selectors.append({"virtualMatchString": str(cpe).strip()})
        for keyword in options.get("keyword") or []:
            selectors.append({"keywordSearch": str(keyword).strip()})
        return [selector for selector in selectors if all(selector.values())]

    def _load(self, options: dict[str, Any]) -> list[dict[str, Any]]:
        if options.get("input"):
            path = Path(options["input"])
            if not path.is_file():
                raise CommandError(f"Input file not found: {path}")
            data = json.loads(path.read_text(encoding="utf-8"))
            return self._vulnerabilities(data)

        selectors = self._selectors(options)
        if not selectors:
            raise CommandError("Provide --cpe, --keyword, --cve, --preset or --input.")

        headers = {"Accept": "application/json", "User-Agent": "vulncult-catalog/2.0"}
        if options.get("api_key"):
            headers["apiKey"] = str(options["api_key"])
        records: list[dict[str, Any]] = []
        per_selector = max(1, int(options["per_selector"]))
        for selector in selectors:
            try:
                page = self._fetch_selector(
                    selector=selector,
                    headers=headers,
                    api_key=bool(options.get("api_key")),
                    per_selector=per_selector,
                )
            except CommandError as exc:
                self.stderr.write(self.style.WARNING(f"Skipping {selector}: {exc}"))
                continue
            records.extend(page)
        return records

    def _fetch_selector(
        self,
        selector: dict[str, str],
        headers: dict[str, str],
        api_key: bool,
        per_selector: int,
    ) -> list[dict[str, Any]]:
        records: list[dict[str, Any]] = []
        start_index = 0
        total: int | None = None
        page_size = 1 if "cveId" in selector else min(50, per_selector)
        while total is None or (start_index < total and len(records) < per_selector):
            params = {**selector, "resultsPerPage": page_size, "startIndex": start_index}
            data = self._request(params, headers)
            page = self._vulnerabilities(data)
            records.extend(page)
            total = int(data.get("totalResults", len(records)))
            start_index += len(page)
            if not page or len(records) >= total or "cveId" in selector:
                break
            if not api_key:
                time.sleep(6)
        return records[:per_selector]

    def _request(self, params: dict[str, Any], headers: dict[str, str]) -> dict[str, Any]:
        last_error = ""
        for attempt in range(3):
            try:
                response = requests.get(NVD_API, params=params, headers=headers, timeout=90)
            except requests.RequestException as exc:
                last_error = str(exc)
            else:
                if response.status_code in {403, 429}:
                    raise CommandError(
                        "NVD rejected the request; set NVD_API_KEY or retry after the rate-limit window."
                    )
                if response.ok:
                    try:
                        return response.json()
                    except ValueError as exc:
                        raise CommandError("NVD returned invalid JSON.") from exc
                last_error = f"HTTP {response.status_code}: {response.text[:200]}"
            if attempt < 2:
                time.sleep(3 * (attempt + 1))
        raise CommandError(last_error or "NVD request failed.")

    @staticmethod
    def _vulnerabilities(data: Any) -> list[dict[str, Any]]:
        if isinstance(data, list):
            return data
        if isinstance(data, dict) and isinstance(data.get("vulnerabilities"), list):
            return data["vulnerabilities"]
        raise CommandError("Expected an NVD response with a vulnerabilities array.")
