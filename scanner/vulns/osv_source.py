"""OSV source: advisories per registry package, mapped to AffectedRange rows."""
from __future__ import annotations

from typing import Any

from django.db import transaction

from scanner.models import Advisory
from scanner.vulns.products import PRODUCTS, by_osv
from scanner.vulns.store import Fetch, fits_version, prune_ranges, replace_ranges

OSV_URL = "https://api.osv.dev/v1/query"
OSV_SEVERITY = {"critical": "critical", "high": "high", "moderate": "medium", "medium": "medium", "low": "low"}


def osv_ranges(vuln: dict, product_key: str) -> list[dict]:
    """Ranges from ``affected[].ranges[].events`` for the given registry product."""
    ranges: list[dict] = []
    for affected in vuln.get("affected") or []:
        package = affected.get("package") or {}
        product = by_osv(package.get("ecosystem") or "", package.get("name") or "")
        if product is None or product.key != product_key:
            continue
        for block in affected.get("ranges") or []:
            if block.get("type") not in ("SEMVER", "ECOSYSTEM"):
                continue
            start: str | None = None
            for event in block.get("events") or []:
                if "introduced" in event:
                    start = "" if event["introduced"] == "0" else str(event["introduced"])
                    continue
                if start is None:
                    continue
                if "fixed" in event:
                    end, inclusive, fixed = str(event["fixed"]), False, str(event["fixed"])
                elif "last_affected" in event:
                    end, inclusive, fixed = str(event["last_affected"]), True, ""
                else:
                    continue
                ranges.append(_osv_range(product_key, start, end, inclusive, fixed))
                start = None
            if start is not None:  # introduced with no end: every later version
                ranges.append(_osv_range(product_key, start, "", False, ""))
    return [r for r in ranges if all(fits_version(r[k]) for k in ("version_start", "version_end", "fixed_version"))]


def _osv_range(product_key: str, start: str, end: str, end_inclusive: bool, fixed: str) -> dict:
    return dict(
        product_key=product_key,
        version_start=start,
        start_inclusive=True,
        version_end=end,
        end_inclusive=end_inclusive,
        fixed_version=fixed,
    )


def _osv_cves(vuln: dict) -> list[str]:
    ids = [str(vuln.get("id") or "")] + [str(alias) for alias in vuln.get("aliases") or []]
    return sorted({value for value in ids if value.startswith("CVE-") and len(value) <= 32})


def sync_osv(fetch: Fetch) -> tuple[int, list[str]]:
    """Store OSV advisories for every registry package; ``(cves stored, problems)``.

    OSV is read in full each run, so once all of a product's package queries
    completed, its ``osv`` ranges whose CVE no longer comes back (or was withdrawn)
    are deleted. A failed query raises before the prune; a refused prune (see
    ``prune_ranges``) is reported in ``problems``.
    """
    seen: set[str] = set()
    problems: list[str] = []
    for product in PRODUCTS.values():
        if not product.osv:
            continue
        by_cve: dict[str, tuple[dict, list[dict]]] = {}
        for ecosystem, package in product.osv:
            body: dict[str, Any] = {"package": {"ecosystem": ecosystem, "name": package}}
            while True:
                data = fetch(OSV_URL, {"json": body})
                for vuln in data.get("vulns") or []:
                    if vuln.get("withdrawn"):
                        continue
                    ranges = osv_ranges(vuln, product.key)
                    for cve_id in _osv_cves(vuln):
                        by_cve.setdefault(cve_id, (vuln, []))[1].extend(ranges)
                token = data.get("next_page_token")
                if not token:
                    break
                body = {**body, "page_token": token}
        for cve_id, (vuln, ranges) in by_cve.items():
            _store_osv(cve_id, vuln, product.key, ranges)
            seen.add(cve_id)
        prune_ranges("osv", product.key, by_cve, problems)
    return len(seen), problems


def _store_osv(cve_id: str, vuln: dict, product_key: str, ranges: list[dict]) -> None:
    severity = OSV_SEVERITY.get(str((vuln.get("database_specific") or {}).get("severity") or "").lower(), "unknown")
    summary = str(vuln.get("summary") or "").strip()
    with transaction.atomic():
        advisory, created = Advisory.objects.get_or_create(
            cve_id=cve_id,
            defaults={
                "title": (summary or cve_id)[:512],
                "description": str(vuln.get("details") or ""),
                "severity": severity,
                "source": "osv",
                "source_url": f"https://osv.dev/vulnerability/{vuln.get('id')}",
            },
        )
        if not created and advisory.severity == "unknown" and severity != "unknown":
            advisory.severity = severity
            advisory.save(update_fields=["severity", "updated_at"])
        replace_ranges(advisory, "osv", [product_key], ranges)
