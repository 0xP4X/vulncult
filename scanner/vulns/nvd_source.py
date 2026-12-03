"""NVD 2.0 source: CVEs for registry CPEs, mapped to AffectedRange rows."""
from __future__ import annotations

import os
import re
import time
from datetime import datetime, timedelta, timezone as datetime_timezone
from typing import Iterable

from django.db import transaction
from django.utils import timezone

from scanner.management.commands.import_nvd_cves import _normalize_entry
from scanner.models import Advisory
from scanner.nvd import parse_cve
from scanner.vulns.products import PRODUCTS, by_cpe
from scanner.vulns.store import Fetch, fits_version, merge_unique, replace_ranges

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
NVD_PAGE_SIZE = 2000
NVD_MAX_WINDOW = timedelta(days=120)  # NVD rejects lastMod ranges longer than this


def _cpe_parts(criteria: str) -> list[str]:
    return re.split(r"(?<!\\):", criteria or "")


def cpe_pair(criteria: str) -> str:
    parts = _cpe_parts(criteria)
    return f"{parts[3]}:{parts[4]}".lower() if len(parts) > 4 else ""


def cpe_matches(cve: dict) -> list[dict]:
    return [
        match
        for configuration in cve.get("configurations") or []
        for node in configuration.get("nodes") or []
        for match in node.get("cpeMatch") or []
    ]


def nvd_ranges(affected: Iterable[dict]) -> list[dict]:
    """Registry ranges from ``parse_cve``'s CPE-match ``affected`` entries."""
    ranges: list[dict] = []
    for item in affected:
        if not item.get("vulnerable") or not item.get("criteria"):
            continue
        product = by_cpe(cpe_pair(item["criteria"]))
        if product is None:
            continue
        parts = _cpe_parts(item["criteria"])
        exact = parts[5] if len(parts) > 5 else "*"
        if exact not in ("*", "-", ""):
            start, start_inc, end, end_inc, fixed = exact, True, exact, True, ""
        else:
            start = item.get("version_start_including") or item.get("version_start_excluding") or ""
            start_inc = not item.get("version_start_excluding")
            end = item.get("version_end_excluding") or item.get("version_end_including") or ""
            end_inc = bool(item.get("version_end_including")) and not item.get("version_end_excluding")
            fixed = item.get("version_end_excluding") or ""
        if not all(fits_version(value) for value in (start, end, fixed)):
            continue
        ranges.append(
            dict(
                product_key=product.key,
                version_start=start,
                start_inclusive=start_inc,
                version_end=end,
                end_inclusive=end_inc,
                fixed_version=fixed,
            )
        )
    return ranges


def _store_nvd(item: dict) -> bool:
    parsed = parse_cve(item)
    if parsed is None or len(parsed["cve_id"]) > 32:
        return False
    parsed = _normalize_entry(parsed)
    ranges = nvd_ranges(parsed["affected"])
    values = {
        "title": parsed["title"][:512],
        "description": parsed["description"],
        "published": parsed["published"],
        "modified": parsed["modified"],
        "severity": parsed["severity"][:16],
        "cvss_score": str(parsed["cvss_score"] or ""),
        "cvss_vector": parsed["cvss_vector"][:255],
        "cwe_ids": parsed["cwe_ids"],
        "fixed_versions": parsed["fixed_versions"],
        "raw": parsed["raw"],
    }
    # known_exploited is left to the KEV source, the authoritative list.
    with transaction.atomic():
        advisory, created = Advisory.objects.get_or_create(
            cve_id=parsed["cve_id"],
            defaults={
                **values,
                "references": parsed["references"],
                "products": parsed["products"],
                "affected": parsed["affected"],
                "source": "nvd",
                "source_url": parsed["source_url"],
            },
        )
        if not created:
            if values["severity"] == "unknown":  # no CVSS yet: keep what other sources gave
                for field in ("severity", "cvss_score", "cvss_vector"):
                    values.pop(field)
            for field, value in values.items():
                setattr(advisory, field, value)
            advisory.references = merge_unique(advisory.references, parsed["references"])
            advisory.products = merge_unique(advisory.products, parsed["products"])
            advisory.affected = merge_unique(advisory.affected, parsed["affected"])
            advisory.save()
        replace_ranges(advisory, "nvd", PRODUCTS.keys(), ranges)
    return True


def _nvd_window(since: datetime | None) -> dict:
    if since is None:
        return {}
    now = timezone.now()
    if now - since > NVD_MAX_WINDOW:
        return {}  # too old for an incremental query: take everything
    fmt = "%Y-%m-%dT%H:%M:%S.000Z"
    return {
        "lastModStartDate": since.astimezone(datetime_timezone.utc).strftime(fmt),
        "lastModEndDate": now.astimezone(datetime_timezone.utc).strftime(fmt),
    }


def sync_nvd(fetch: Fetch, since: datetime | None, delay: float) -> int:
    api_key = os.environ.get("VV_NVD_API_KEY", "")
    headers = {"apiKey": api_key} if api_key else {}
    window = _nvd_window(since)
    seen: set[str] = set()
    first_request = True
    for pair in sorted({cpe for product in PRODUCTS.values() for cpe in product.cpes}):
        start = 0
        while True:
            if not first_request and delay:
                time.sleep(delay)
            first_request = False
            params = {
                "virtualMatchString": f"cpe:2.3:*:{pair}",
                "startIndex": start,
                "resultsPerPage": NVD_PAGE_SIZE,
                **window,
            }
            data = fetch(NVD_URL, {"params": params, "headers": headers})
            page = data.get("vulnerabilities") or []
            for item in page:
                cve_id = ((item.get("cve") or {}).get("id") or "")
                if cve_id in seen:
                    continue
                if _store_nvd(item):
                    seen.add(cve_id)
            start += len(page)
            if not page or start >= int(data.get("totalResults") or 0):
                break
    return len(seen)
