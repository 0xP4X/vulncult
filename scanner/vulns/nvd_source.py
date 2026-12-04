"""NVD 2.0 source: CVEs for registry CPEs, mapped to AffectedRange rows."""
from __future__ import annotations

import os
import re
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone as datetime_timezone
from typing import Iterable

from django.db import transaction
from django.utils import timezone

from scanner.management.commands.import_nvd_cves import _normalize_entry
from scanner.models import Advisory, AffectedRange
from scanner.nvd import parse_cve
from scanner.vulns.products import PRODUCTS, by_cpe
from scanner.vulns.store import (
    BREAKER_MESSAGE,
    MAX_CONSECUTIVE_FAILURES,
    Fetch,
    TruncatedFeed,
    fits_version,
    merge_unique,
    prune_ranges,
    replace_ranges,
    summarize_problems,
)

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


def nvd_ranges(affected: Iterable[dict]) -> tuple[list[dict], int]:
    """Registry ranges from ``parse_cve``'s CPE-match ``affected`` entries.

    Returns ``(ranges, unbounded)``: CPEs with version ``-`` (not applicable) or
    ``*`` with no start/end bound carry no version information and would match
    every version, so they are skipped and counted instead.
    """
    ranges: list[dict] = []
    unbounded = 0
    for item in affected:
        if not item.get("vulnerable") or not item.get("criteria"):
            continue
        product = by_cpe(cpe_pair(item["criteria"]))
        if product is None:
            continue
        parts = _cpe_parts(item["criteria"])
        exact = parts[5] if len(parts) > 5 else "*"
        if exact == "-":
            unbounded += 1
            continue
        if exact not in ("*", ""):
            start, start_inc, end, end_inc, fixed = exact, True, exact, True, ""
        else:
            start = item.get("version_start_including") or item.get("version_start_excluding") or ""
            start_inc = not item.get("version_start_excluding")
            end = item.get("version_end_excluding") or item.get("version_end_including") or ""
            end_inc = bool(item.get("version_end_including")) and not item.get("version_end_excluding")
            fixed = item.get("version_end_excluding") or ""
            if not start and not end:
                unbounded += 1
                continue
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
    return ranges, unbounded


def cpe_affected(cve: dict) -> list[dict]:
    """CPE-match entries of an NVD record, in ``nvd_ranges``' input shape.

    Read straight from ``configurations``: ``parse_cve`` prefers the CVE 5
    ``affected`` block when a record has one, which drops these.
    """
    return [
        {
            "criteria": str(match.get("criteria") or ""),
            "vulnerable": bool(match.get("vulnerable")),
            "version_start_including": str(match.get("versionStartIncluding") or ""),
            "version_start_excluding": str(match.get("versionStartExcluding") or ""),
            "version_end_including": str(match.get("versionEndIncluding") or ""),
            "version_end_excluding": str(match.get("versionEndExcluding") or ""),
        }
        for match in cpe_matches(cve)
    ]


def _norm(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", (text or "").lower()).strip("_")


# Registry lookups for CVE 5 vendor/product names: an exact "vendor:product"
# CPE pair after normalising, or the product's display name.
_BY_PAIR = {f"{_norm(c.split(':')[0])}:{_norm(c.split(':')[1])}": p for p in PRODUCTS.values() for c in p.cpes if ":" in c}
_BY_NAME = {_norm(p.name): p for p in PRODUCTS.values()}
_OPEN = {"", "0", "*", "-", "n/a", "unspecified"}


def _cve5_product(vendor: str, product: str):
    return _BY_PAIR.get(f"{_norm(vendor)}:{_norm(product)}") or _BY_NAME.get(_norm(product))


def cve5_ranges(affected: Iterable[dict]) -> tuple[list[dict], int]:
    """Registry ranges from CVE 5 ``affected`` entries (vendor, product, versions).

    Only ``status: affected`` with a non-git version scheme count. ``version``
    is the inclusive start (open when 0/*), ``lessThan`` the exclusive end and
    fix, ``lessThanOrEqual`` the inclusive end; a bare version is that version
    alone. Entries with neither bound would match everything and are skipped.
    """
    ranges: list[dict] = []
    unbounded = 0
    for item in affected:
        if not isinstance(item, dict) or str(item.get("status") or "").lower() != "affected":
            continue
        if str(item.get("version_type") or "").lower() == "git":
            continue
        product = _cve5_product(str(item.get("vendor") or ""), str(item.get("product") or ""))
        if product is None:
            continue
        version = str(item.get("version") or "").strip()
        less_than = str(item.get("less_than") or "").strip()
        less_equal = str(item.get("less_than_or_equal") or "").strip()
        start = "" if version.lower() in _OPEN else version
        if less_than and less_than != "*":
            end, end_inc, fixed = less_than, False, less_than
        elif less_equal and less_equal != "*":
            end, end_inc, fixed = less_equal, True, ""
        elif start:
            end, end_inc, fixed = start, True, ""
        else:
            end, end_inc, fixed = "", False, ""
        if not start and not end:
            unbounded += 1
            continue
        if not all(fits_version(value) for value in (start, end, fixed)):
            continue
        ranges.append(
            dict(
                product_key=product.key,
                version_start=start,
                start_inclusive=True,
                version_end=end,
                end_inclusive=end_inc,
                fixed_version=fixed,
            )
        )
    return ranges, unbounded


def cve_ranges(cve: dict, parsed_affected: Iterable[dict]) -> tuple[list[dict], int]:
    """Ranges for one NVD record: CPE configurations first, CVE 5 data otherwise."""
    ranges, unbounded = nvd_ranges(cpe_affected(cve))
    if ranges:
        return ranges, unbounded
    fallback, more = cve5_ranges(parsed_affected)
    return fallback, unbounded + more


def _store_nvd(item: dict, result: NvdResult) -> bool:
    cve = item.get("cve") or {}
    if str(cve.get("vulnStatus") or "").lower() == "rejected":
        AffectedRange.objects.filter(advisory__cve_id=str(cve.get("id") or ""), source="nvd").delete()
        return False
    parsed = parse_cve(item)
    if parsed is None or len(parsed["cve_id"]) > 32:
        return False
    parsed = _normalize_entry(parsed)
    ranges, unbounded = cve_ranges(cve, parsed["affected"])
    result.unbounded_skipped += unbounded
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
                for name in ("severity", "cvss_score", "cvss_vector"):
                    values.pop(name)
            for name, value in values.items():
                setattr(advisory, name, value)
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


@dataclass
class NvdResult:
    count: int = 0
    unbounded_skipped: int = 0
    failed: int = 0
    messages: list[str] = field(default_factory=list)
    problems: list[str] = field(default_factory=list)  # failed products, refused prunes

    def error(self) -> str:
        """Summary for ``CatalogueSync.errors``: failed CVEs and refused prunes."""
        parts = [summarize_problems(self.problems)] if self.problems else []
        if self.failed:
            parts.append(f"{self.failed} CVE(s) failed: " + "; ".join(self.messages))
        return "; ".join(parts)


def sync_nvd(fetch: Fetch, since: datetime | None, delay: float) -> NvdResult:
    """Store NVD CVEs for every registry CPE pair.

    Each product runs on its own: a failed or truncated query is recorded as
    ``"<product_key>: <error>"`` in ``result.problems``, skips only that product's
    prune, and the next product still runs; after ``MAX_CONSECUTIVE_FAILURES``
    failures in a row the source stops and ``BREAKER_MESSAGE`` leads the problems.
    On a full sync (no usable ``since``
    window) a product whose CPE queries all completed has its ``nvd`` ranges for
    CVEs no longer returned deleted. A CVE that fails to store is counted and
    skipped.
    """
    api_key = os.environ.get("VV_NVD_API_KEY", "")
    state = _NvdRun(
        fetch=fetch,
        headers={"apiKey": api_key} if api_key else {},
        window=_nvd_window(since),
        delay=delay,
        result=NvdResult(),
    )
    consecutive = 0
    for product in PRODUCTS.values():
        try:
            returned = state.query_product(product.cpes)
        except Exception as exc:  # one product must never stop the others
            state.result.problems.append(f"{product.key}: {type(exc).__name__}: {exc}"[:300])
            consecutive += 1
            if consecutive >= MAX_CONSECUTIVE_FAILURES:  # the feed itself is down
                state.result.problems.insert(0, BREAKER_MESSAGE)
                break
            continue
        if product.cpes:  # only a real answer from NVD resets the breaker
            consecutive = 0
        if not state.window:
            prune_ranges("nvd", product.key, returned, state.result.problems)
    state.result.count = len(state.stored)
    return state.result


@dataclass
class _NvdRun:
    fetch: Fetch
    headers: dict
    window: dict
    delay: float
    result: NvdResult
    stored: set[str] = field(default_factory=set)
    attempted: set[str] = field(default_factory=set)
    requests: int = 0

    def query_product(self, pairs: Iterable[str]) -> set[str]:
        """CVE ids NVD returns for these CPE pairs, storing each new one; raises on a fault."""
        returned: set[str] = set()
        for pair in pairs:
            start = 0
            while True:
                if self.requests and self.delay:
                    time.sleep(self.delay)
                self.requests += 1
                params = {
                    "virtualMatchString": f"cpe:2.3:*:{pair}",
                    "startIndex": start,
                    "resultsPerPage": NVD_PAGE_SIZE,
                    **self.window,
                }
                data = self.fetch(NVD_URL, {"params": params, "headers": self.headers})
                page = data.get("vulnerabilities") or []
                for item in page:
                    cve_id = str((item.get("cve") or {}).get("id") or "")
                    returned.add(cve_id)
                    self._store(cve_id, item)
                start += len(page)
                total = int(data.get("totalResults") or 0)
                if start >= total:
                    break
                if not page:
                    raise TruncatedFeed(f"NVD {pair}: empty page at {start} of {total} results")
        return returned

    def _store(self, cve_id: str, item: dict) -> None:
        if cve_id in self.attempted:
            return
        self.attempted.add(cve_id)
        try:
            if _store_nvd(item, self.result):
                self.stored.add(cve_id)
        except Exception as exc:  # one bad record must not stop the source
            self.result.failed += 1
            if len(self.result.messages) < 3:
                self.result.messages.append(f"{cve_id}: {type(exc).__name__}: {exc}"[:300])
