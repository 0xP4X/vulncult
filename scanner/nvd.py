from __future__ import annotations

import re
from datetime import timezone as datetime_timezone
from typing import Any, Iterable

from django.utils import timezone
from django.utils.dateparse import parse_datetime

SEVERITY_ORDER = ("critical", "high", "medium", "low", "none", "unknown")


def _timestamp(value: object):
    if not isinstance(value, str) or not value:
        return None
    parsed = parse_datetime(value)
    if parsed is None:
        return None
    if timezone.is_naive(parsed):
        parsed = timezone.make_aware(parsed, datetime_timezone.utc)
    return parsed


def _english_description(cve: dict[str, Any]) -> str:
    for description in cve.get("descriptions") or []:
        if description.get("lang") == "en" and description.get("value"):
            return str(description["value"])
    return ""


def _short_title(description: str, cve_id: str) -> str:
    sentence = re.split(r"(?<=[.!?])\s+", description.strip(), maxsplit=1)[0]
    title = sentence or description or cve_id
    return title if len(title) <= 220 else f"{title[:217].rstrip()}..."


def _metric(cve: dict[str, Any]) -> dict[str, Any]:
    metrics = cve.get("metrics") or {}
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(key) or []
        if not entries:
            continue
        primary = next((entry for entry in entries if entry.get("type") == "Primary"), entries[0])
        data = primary.get("cvssData") or {}
        severity = data.get("baseSeverity") or primary.get("baseSeverity") or "unknown"
        return {
            "severity": str(severity).lower(),
            "score": data.get("baseScore"),
            "vector": str(data.get("vectorString") or ""),
        }
    return {"severity": "unknown", "score": None, "vector": ""}


def _cwe_ids(cve: dict[str, Any]) -> list[str]:
    values: list[str] = []
    for weakness in cve.get("weaknesses") or []:
        for description in weakness.get("description") or []:
            value = str(description.get("value") or "").strip()
            if value.startswith("CWE-") and value not in values:
                values.append(value)
    return values


def _references(cve: dict[str, Any]) -> list[dict[str, str]]:
    values: list[dict[str, str]] = []
    seen: set[str] = set()
    for reference in cve.get("references") or []:
        url = str(reference.get("url") or "").strip()
        if not url or url in seen:
            continue
        seen.add(url)
        values.append({"url": url, "source": str(reference.get("source") or "")})
    return values


def _affected(cve: dict[str, Any]) -> list[dict[str, Any]]:
    values: list[dict[str, Any]] = []
    for group in cve.get("affected") or []:
        for data in group.get("affectedData") or []:
            base = {
                "vendor": str(data.get("vendor") or ""),
                "product": str(data.get("product") or ""),
                "platforms": list(data.get("platforms") or []),
                "modules": list(data.get("modules") or []),
                "repo": str(data.get("repo") or ""),
            }
            for version in data.get("versions") or []:
                values.append(
                    {
                        **base,
                        "version": str(version.get("version") or ""),
                        "less_than": str(version.get("lessThan") or ""),
                        "less_than_or_equal": str(version.get("lessThanOrEqual") or ""),
                        "status": str(version.get("status") or ""),
                        "version_type": str(version.get("versionType") or ""),
                    }
                )

    if values:
        return values

    for configuration in cve.get("configurations") or []:
        for node in configuration.get("nodes") or []:
            for match in node.get("cpeMatch") or []:
                values.append(
                    {
                        "criteria": str(match.get("criteria") or ""),
                        "vulnerable": bool(match.get("vulnerable")),
                        "version_start_including": str(match.get("versionStartIncluding") or ""),
                        "version_start_excluding": str(match.get("versionStartExcluding") or ""),
                        "version_end_including": str(match.get("versionEndIncluding") or ""),
                        "version_end_excluding": str(match.get("versionEndExcluding") or ""),
                    }
                )
    return values


def _products(affected: Iterable[dict[str, Any]]) -> list[str]:
    products: list[str] = []
    for item in affected:
        vendor = str(item.get("vendor") or "").strip()
        product = str(item.get("product") or "").strip()
        label = ": ".join(part for part in (vendor, product) if part)
        if not label and item.get("criteria"):
            label = str(item["criteria"]).split(":*:*")[0]
        if label and label not in products:
            products.append(label)
    return products


def _fixed_versions(affected: Iterable[dict[str, Any]]) -> list[str]:
    versions: list[str] = []
    for item in affected:
        candidate = str(item.get("less_than") or item.get("version_end_excluding") or "").strip()
        if candidate and candidate not in versions:
            versions.append(candidate)
    return versions


def parse_cve(item: dict[str, Any]) -> dict[str, Any] | None:
    cve = item.get("cve") if isinstance(item, dict) else None
    if not isinstance(cve, dict):
        return None
    cve_id = str(cve.get("id") or "").strip()
    if not cve_id.startswith("CVE-"):
        return None

    description = _english_description(cve)
    metric = _metric(cve)
    affected = _affected(cve)
    products = _products(affected)
    title = str(cve.get("cisaVulnerabilityName") or "").strip()
    if not title:
        title = _short_title(description, cve_id)

    return {
        "cve_id": cve_id,
        "title": title,
        "description": description,
        "published": _timestamp(cve.get("published")),
        "modified": _timestamp(cve.get("lastModified")),
        "severity": metric["severity"],
        "cvss_score": metric["score"],
        "cvss_vector": metric["vector"],
        "cwe_ids": _cwe_ids(cve),
        "references": _references(cve),
        "products": products,
        "affected": affected,
        "fixed_versions": _fixed_versions(affected),
        "known_exploited": bool(cve.get("cisaExploitAdd")),
        "source": "nvd",
        "source_url": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
        "raw": cve,
    }
