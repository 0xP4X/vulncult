from __future__ import annotations

from datetime import datetime
from typing import Any, Iterable

import requests

CVEORG_URL = "https://cveawg.mitre.org/api/cve/{cve_id}"


def fetch_cve_record(cve_id: str, timeout: int = 20) -> dict[str, Any] | None:
    response = requests.get(CVEORG_URL.format(cve_id=cve_id), timeout=timeout)
    if response.status_code == 404:
        return None
    response.raise_for_status()
    payload = response.json()
    if not isinstance(payload, dict):
        raise ValueError("CVE.org returned a non-object response")
    return payload


def parse_cve_record(payload: dict[str, Any]) -> dict[str, Any] | None:
    containers = payload.get("containers")
    if not isinstance(containers, dict):
        return None
    cna = containers.get("cna")
    if not isinstance(cna, dict):
        return None
    metadata = payload.get("cveMetadata") if isinstance(payload.get("cveMetadata"), dict) else {}

    metrics = []
    for container in [cna, *(containers.get("adp") or [])]:
        if isinstance(container, dict):
            metrics.extend(container.get("metrics") or [])
    score, severity, vector = _cvss(metrics)

    affected = _affected(cna.get("affected") or [])
    products = _products(affected)
    fixed_versions = _fixed_versions(affected)
    references = _references(cna.get("references") or [])
    description = _description(cna.get("descriptions") or [])
    title = str(cna.get("title") or "").strip()
    if not title and description:
        title = description.split(". ")[0][:240]

    return {
        "title": title,
        "description": description,
        "published": _timestamp(metadata.get("datePublished")),
        "modified": _timestamp(metadata.get("dateUpdated")),
        "severity": severity,
        "cvss_score": score,
        "cvss_vector": vector,
        "cwe_ids": _cwe(cna.get("problemTypes") or []),
        "references": references,
        "products": products,
        "affected": affected,
        "fixed_versions": fixed_versions,
        "source": "cveorg",
        "source_url": f"https://www.cve.org/CVERecord?id={metadata.get('cveId') or ''}",
    }


def _cvss(metrics: Iterable[object]) -> tuple[float | None, str, str]:
    candidates: list[tuple[int, float, str, str]] = []
    for metric in metrics:
        if not isinstance(metric, dict):
            continue
        for key, priority in (
            ("cvssV4_0", 5),
            ("cvssV3_1", 4),
            ("cvssV3_0", 3),
            ("cvssV2_0", 2),
        ):
            data = metric.get(key)
            if not isinstance(data, dict):
                continue
            try:
                score = float(data.get("baseScore"))
            except (TypeError, ValueError):
                continue
            severity = str(data.get("baseSeverity") or "").strip().lower()
            if not severity:
                severity = "high" if score >= 7 else "medium" if score >= 4 else "low"
            vector = str(data.get("vectorString") or "").strip()
            candidates.append((priority, score, severity, vector))
    if not candidates:
        return None, "unknown", ""
    _, score, severity, vector = max(candidates, key=lambda item: (item[0], item[1]))
    if severity not in {"critical", "high", "medium", "low"}:
        severity = "high" if score >= 7 else "medium" if score >= 4 else "low"
    return score, severity, vector


def _affected(items: Iterable[object]) -> list[dict[str, Any]]:
    values: list[dict[str, Any]] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        vendor = str(item.get("vendor") or "").strip()
        product = str(item.get("product") or "").strip()
        for version in item.get("versions") or []:
            if not isinstance(version, dict):
                continue
            changes = []
            for change in version.get("changes") or []:
                if isinstance(change, dict):
                    changes.append(
                        {
                            "at": str(change.get("at") or ""),
                            "status": str(change.get("status") or ""),
                        }
                    )
            values.append(
                {
                    "vendor": vendor,
                    "product": product,
                    "version": str(version.get("version") or ""),
                    "less_than": str(version.get("lessThan") or ""),
                    "less_than_or_equal": str(version.get("lessThanOrEqual") or ""),
                    "status": str(version.get("status") or ""),
                    "version_type": str(version.get("versionType") or ""),
                    "changes": changes,
                }
            )
    return values


def _products(affected: Iterable[dict[str, Any]]) -> list[str]:
    products: list[str] = []
    for item in affected:
        label = ": ".join(
            part for part in (item.get("vendor"), item.get("product")) if part
        )
        if label and label not in products:
            products.append(label)
    return products


def _fixed_versions(affected: Iterable[dict[str, Any]]) -> list[str]:
    versions: list[str] = []
    for item in affected:
        if item.get("status") == "unaffected" and item.get("version"):
            versions.append(str(item["version"]))
        for change in item.get("changes") or []:
            if change.get("status") == "unaffected" and change.get("at"):
                versions.append(str(change["at"]))
    return list(dict.fromkeys(versions))


def _references(items: Iterable[object]) -> list[dict[str, str]]:
    values: list[dict[str, str]] = []
    seen: set[str] = set()
    for item in items:
        if not isinstance(item, dict):
            continue
        url = str(item.get("url") or "").strip()
        if not url or url in seen:
            continue
        seen.add(url)
        values.append({"url": url, "source": "cveorg"})
    return values


def _description(items: Iterable[object]) -> str:
    for item in items:
        if isinstance(item, dict) and str(item.get("lang") or "").lower().startswith("en"):
            return str(item.get("value") or "").strip()
    return ""


def _cwe(items: Iterable[object]) -> list[str]:
    values: list[str] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        for description in item.get("descriptions") or []:
            if not isinstance(description, dict):
                continue
            cwe_id = str(description.get("cweId") or "").strip()
            if cwe_id.startswith("CWE-") and cwe_id not in values:
                values.append(cwe_id)
    return values


def _timestamp(value: object) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
