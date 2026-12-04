"""NVD enrichment: CVSS and metadata for advisories no other source scored.

The NVD source only asks NVD about CVEs of registry products, and the CISA KEV
feed carries no CVSS, so KEV entries for other products stay "unknown". This
step asks NVD for those CVEs one by one (``cveId``), newest KEV entries first,
capped per run so the backlog converges over a few days within NVD's rate
limits. Version ranges are added only when a CPE maps to a registry product
(the same mapping as the NVD source); otherwise only metadata is stored.

Each CVE's last check is kept in ``Advisory.raw["nvd_enrich"]`` so a CVE NVD
does not know is asked again at most weekly, and one NVD has not scored yet at
most daily.
"""
from __future__ import annotations

import os
import time
from dataclasses import dataclass, field
from datetime import timedelta

from django.db import transaction
from django.db.models import Q
from django.utils import timezone
from django.utils.dateparse import parse_datetime

from scanner.management.commands.import_nvd_cves import _normalize_entry
from scanner.models import Advisory
from scanner.nvd import parse_cve
from scanner.vulns.nvd_source import NVD_URL, cve_ranges
from scanner.vulns.store import (
    BREAKER_MESSAGE,
    MAX_CONSECUTIVE_FAILURES,
    Fetch,
    merge_unique,
    replace_ranges,
)

NVD_ENRICH_LIMIT = 200  # CVEs per run without VV_NVD_API_KEY (6 s apart: about 20 minutes)
NVD_ENRICH_LIMIT_WITH_KEY = 2000  # with a key NVD allows ten times the request rate
RETRY_MISSING = timedelta(days=7)  # NVD does not know the CVE (empty answer or 404)
RETRY_UNSCORED = timedelta(hours=20)  # NVD knows it but has not scored it yet
MARKER = "nvd_enrich"


def enrich_limit() -> int:
    return NVD_ENRICH_LIMIT_WITH_KEY if os.environ.get("VV_NVD_API_KEY") else NVD_ENRICH_LIMIT


@dataclass
class EnrichResult:
    count: int = 0  # advisories that received a CVSS score
    attempted: int = 0
    missing: int = 0
    failed: int = 0
    stopped: bool = False
    messages: list[str] = field(default_factory=list)

    def error(self) -> str:
        parts = [BREAKER_MESSAGE] if self.stopped else []
        if self.failed:
            parts.append(f"{self.failed} CVE(s) failed: " + "; ".join(self.messages))
        return "; ".join(parts)


def _unscored():
    return Q(severity__in=["unknown", ""]) | Q(cvss_score="")


def _due(marker, now) -> tuple[bool, bool]:
    """(due now, checked before) for one advisory's enrichment marker."""
    if not isinstance(marker, dict):
        return True, False
    checked = parse_datetime(str(marker.get("checked_at") or ""))
    if checked is None:
        return True, False
    wait = RETRY_MISSING if marker.get("missing") else RETRY_UNSCORED
    return now - checked >= wait, True


def candidates(limit: int) -> list[int]:
    """Advisory ids to ask NVD about: never-checked first, KEV-listed first, then newest."""
    now = timezone.now()
    rows = (
        Advisory.objects.filter(_unscored())
        .exclude(status=Advisory.Status.RETIRED)
        .values_list("pk", "known_exploited", "published", f"raw__{MARKER}")
    )
    due = []
    for pk, kev, published, marker in rows.iterator():
        ready, checked_before = _due(marker, now)
        if ready:
            stamp = published.timestamp() if published else float("-inf")
            due.append(((checked_before, not kev, -stamp), pk))
    due.sort(key=lambda row: row[0])
    return [pk for _, pk in due[:limit]]


def _not_found(exc: Exception) -> bool:
    return getattr(getattr(exc, "response", None), "status_code", None) == 404


def _marker(*, missing: bool) -> dict:
    return {"checked_at": timezone.now().isoformat(), "missing": missing}


def _mark_missing(advisory: Advisory) -> None:
    raw = advisory.raw if isinstance(advisory.raw, dict) else {}
    advisory.raw = {**raw, MARKER: _marker(missing=True)}
    advisory.save(update_fields=["raw", "updated_at"])


def _apply(advisory: Advisory, item: dict) -> bool:
    """Store NVD's record on the advisory; True when it now has a CVSS score."""
    parsed = parse_cve(item)
    if parsed is None or parsed["cve_id"].upper() != advisory.cve_id.upper():
        _mark_missing(advisory)
        return False
    if str((item.get("cve") or {}).get("vulnStatus") or "").lower() == "rejected":
        _mark_missing(advisory)
        return False
    parsed = _normalize_entry(parsed)
    scored = parsed["severity"] not in ("unknown", "") and parsed["cvss_score"] not in (None, "")
    with transaction.atomic():
        if scored:
            advisory.severity = parsed["severity"][:16]
            advisory.cvss_score = str(parsed["cvss_score"])
            advisory.cvss_vector = parsed["cvss_vector"][:255]
        advisory.cwe_ids = merge_unique(advisory.cwe_ids, parsed["cwe_ids"])
        advisory.references = merge_unique(advisory.references, parsed["references"])
        advisory.products = merge_unique(advisory.products, parsed["products"])
        advisory.affected = merge_unique(advisory.affected, parsed["affected"])
        advisory.fixed_versions = merge_unique(advisory.fixed_versions, parsed["fixed_versions"])
        if not advisory.description:
            advisory.description = parsed["description"]
        if (not advisory.title or advisory.title == advisory.cve_id) and parsed["title"]:
            advisory.title = parsed["title"][:512]
        if parsed["published"]:
            advisory.published = parsed["published"]
        if parsed["modified"]:
            advisory.modified = parsed["modified"]
        # known_exploited stays with the KEV source, the authoritative list.
        advisory.raw = {**parsed["raw"], MARKER: _marker(missing=False)}
        advisory.save()
        ranges, _ = cve_ranges(item.get("cve") or {}, parsed["affected"])
        if ranges:  # only CPEs of registry products; never prunes other ranges
            replace_ranges(advisory, "nvd", {r["product_key"] for r in ranges}, ranges)
    return scored


def enrich_from_nvd(fetch: Fetch, delay: float, limit: int | None = None) -> EnrichResult:
    """Ask NVD for up to ``limit`` unscored advisories; never raises for one CVE."""
    api_key = os.environ.get("VV_NVD_API_KEY", "")
    headers = {"apiKey": api_key} if api_key else {}
    result = EnrichResult()
    consecutive = 0
    for pk in candidates(enrich_limit() if limit is None else limit):
        advisory = Advisory.objects.filter(pk=pk).first()
        if advisory is None:
            continue
        if result.attempted and delay:
            time.sleep(delay)
        result.attempted += 1
        try:
            try:
                data = fetch(NVD_URL, {"params": {"cveId": advisory.cve_id}, "headers": headers})
            except Exception as exc:
                if not _not_found(exc):
                    raise
                data = {"totalResults": 0, "vulnerabilities": []}
            consecutive = 0  # NVD answered
            items = (data or {}).get("vulnerabilities") or []
            if not items:
                result.missing += 1
                _mark_missing(advisory)
                continue
            if _apply(advisory, items[0]):
                result.count += 1
        except Exception as exc:  # one CVE must never stop the step
            result.failed += 1
            consecutive += 1
            if len(result.messages) < 3:
                result.messages.append(f"{advisory.cve_id}: {type(exc).__name__}: {exc}"[:300])
            if consecutive >= MAX_CONSECUTIVE_FAILURES:  # NVD itself is down
                result.stopped = True
                break
    return result
