"""Daily vulnerability catalogue sync: NVD, OSV, CISA KEV and FIRST EPSS.

Only public feeds are downloaded here; scans later match versions against the
stored ``AffectedRange`` rows offline. Each source runs in its own try block and
records its error on the ``CatalogueSync`` row, so one failing feed never stops
the others. All network access goes through an injectable ``fetch(url, options)``
callable, where ``options`` may hold ``params``, ``json`` (a POST body) and
``headers``.
"""
from __future__ import annotations

import gzip
import json
import os
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Iterable

import requests
from django.utils import timezone

from scanner.models import Advisory, AffectedRange, CatalogueSync
from scanner.vulns.epss import EPSS_URL, sync_epss
from scanner.vulns.kev import KEV_URL, sync_kev
from scanner.vulns.nvd_source import NVD_PAGE_SIZE, NVD_URL, cpe_matches, cpe_pair, sync_nvd
from scanner.vulns.osv_source import OSV_URL, sync_osv
from scanner.vulns.products import PRODUCTS
from scanner.vulns.store import Fetch, summarize_problems

__all__ = [
    "EPSS_URL", "KEV_URL", "NVD_URL", "OSV_URL", "SOURCES",
    "changed_cves", "directory_fetch", "http_fetch", "last_nvd_sync_start", "sync_catalogue",
]

SOURCES = ("nvd", "osv", "kev", "epss")
CHECK_ID = "known_vulns"
EPSS_ALERT_THRESHOLD = 0.5


def http_fetch(url: str, options: dict) -> Any:
    """GET (or POST when ``options["json"]`` is set); JSON, or text for CSV feeds."""
    kwargs = {"headers": options.get("headers") or {}, "timeout": 120}
    if "json" in options:
        response = requests.post(url, json=options["json"], **kwargs)
    else:
        response = requests.get(url, params=options.get("params"), **kwargs)
    response.raise_for_status()
    if url.endswith(".gz"):
        return gzip.decompress(response.content).decode("utf-8")
    if url.endswith(".csv"):
        return response.text
    return response.json()


def directory_fetch(directory: str | Path) -> Fetch:
    """A ``fetch`` that answers from saved feed files instead of the network.

    ``nvd*.json`` (NVD 2.0 responses) and ``osv*.json`` (``{"vulns": [...]}``) are
    filtered to the queried CPE or package; ``kev.json`` and ``epss.csv`` are
    returned as they are. A missing feed file raises ``FileNotFoundError`` (an
    empty answer would read as "no CVEs" and prune real coverage).
    """
    root = Path(directory)

    def _file(name: str) -> Path:
        path = root / name
        if not path.is_file():
            raise FileNotFoundError(f"saved feed not found: {path}")
        return path

    def _load(pattern: str, key: str) -> list[dict]:
        paths = sorted(root.glob(pattern))
        if not paths:
            raise FileNotFoundError(f"no saved feed matching {root / pattern}")
        items: list[dict] = []
        for path in paths:
            items.extend(json.loads(path.read_text(encoding="utf-8")).get(key) or [])
        return items

    def fetch(url: str, options: dict) -> Any:
        if url == NVD_URL:
            params = options.get("params") or {}
            wanted = cpe_pair(params.get("virtualMatchString", ""))
            matching = [
                item
                for item in _load("nvd*.json", "vulnerabilities")
                if any(cpe_pair(match["criteria"]) == wanted for match in cpe_matches(item.get("cve") or {}))
            ]
            start = int(params.get("startIndex") or 0)
            size = int(params.get("resultsPerPage") or NVD_PAGE_SIZE)
            return {"totalResults": len(matching), "startIndex": start, "vulnerabilities": matching[start : start + size]}
        if url == OSV_URL:
            package = (options.get("json") or {}).get("package") or {}
            wanted = (package.get("ecosystem"), package.get("name"))
            vulns = [
                vuln
                for vuln in _load("osv*.json", "vulns")
                if any(
                    ((a.get("package") or {}).get("ecosystem"), (a.get("package") or {}).get("name")) == wanted
                    for a in vuln.get("affected") or []
                )
            ]
            return {"vulns": vulns}
        if url == KEV_URL:
            return json.loads(_file("kev.json").read_text(encoding="utf-8"))
        if url == EPSS_URL:
            return _file("epss.csv").read_text(encoding="utf-8")
        raise ValueError(f"no saved feed for {url}")

    return fetch


def _epss_high() -> set[str]:
    high: set[str] = set()
    for cve_id, score in Advisory.objects.exclude(epss_score="").values_list("cve_id", "epss_score"):
        try:
            if float(score) >= EPSS_ALERT_THRESHOLD:
                high.add(cve_id)
        except ValueError:
            continue
    return high


def _known_exploited() -> set[str]:
    return set(Advisory.objects.filter(known_exploited=True).values_list("cve_id", flat=True))


def sync_catalogue(
    *,
    fetch: Fetch = http_fetch,
    since: datetime | None = None,
    sources: Iterable[str] | None = None,
    request_delay: float | None = None,
    on_start: Callable[[CatalogueSync], None] | None = None,
) -> CatalogueSync:
    """Run the sources in order NVD, OSV, KEV, EPSS and return the saved sync row.

    ``since`` limits NVD to records modified after it (the other feeds are read in
    full). ``request_delay`` is the pause between NVD requests; by default 6 s
    without ``VV_NVD_API_KEY`` (0.6 s with one) for live fetches, none otherwise.
    ``on_start`` is called with the new ``running`` row as soon as it is saved, so
    a caller can find (and fail) its own row if the sync is interrupted.
    """
    selected = [name for name in SOURCES if sources is None or name in set(sources)]
    if request_delay is None:
        live = fetch is http_fetch
        request_delay = (0.6 if os.environ.get("VV_NVD_API_KEY") else 6.0) if live else 0.0

    kev_before, epss_before = _known_exploited(), _epss_high()
    sync = CatalogueSync.objects.create(status=CatalogueSync.Status.RUNNING, counts={}, errors={})
    if on_start is not None:
        on_start(sync)

    def run_nvd() -> int:
        result = sync_nvd(fetch, since, request_delay)
        counts["nvd_unbounded_skipped"] = result.unbounded_skipped
        if result.failed or result.problems:
            errors["nvd"] = result.error()[:1000]
        return result.count

    def run_osv() -> int:
        count, problems = sync_osv(fetch)
        if problems:
            errors["osv"] = summarize_problems(problems)[:1000]
        return count

    counts: dict[str, int] = {}
    errors: dict[str, str] = {}
    runners = {
        "nvd": run_nvd,
        "osv": run_osv,
        "kev": lambda: sync_kev(fetch),
        "epss": lambda: sync_epss(fetch),
    }
    for name in selected:
        try:
            counts[name] = runners[name]()
        except Exception as exc:  # one source must never stop the others
            counts[name] = 0
            errors[name] = f"{type(exc).__name__}: {exc}"[:1000]

    sync.counts = counts
    sync.errors = errors
    try:
        covered = AffectedRange.objects.filter(product_key__in=list(PRODUCTS)).values("advisory_id")
        Advisory.objects.filter(status=Advisory.Status.IMPORTED, id__in=covered).update(
            status=Advisory.Status.CHECK_READY, check_id=CHECK_ID
        )
        # Ranges withdrawn upstream: the version check no longer covers these.
        Advisory.objects.filter(status=Advisory.Status.CHECK_READY, check_id=CHECK_ID).exclude(
            id__in=covered
        ).update(status=Advisory.Status.IMPORTED, check_id="")
        sync.changed = (_known_exploited() - kev_before) | (_epss_high() - epss_before)
    except Exception:  # never leave the row "running"
        sync.status = CatalogueSync.Status.FAILED
        sync.finished_at = timezone.now()
        sync.save(update_fields=["counts", "errors", "status", "finished_at"])
        raise
    if not errors:
        sync.status = CatalogueSync.Status.OK
    elif len(errors) == len(selected):
        sync.status = CatalogueSync.Status.FAILED
    else:
        sync.status = CatalogueSync.Status.PARTIAL
    sync.finished_at = timezone.now()
    sync.save(update_fields=["counts", "errors", "status", "finished_at"])
    return sync


def changed_cves(sync: CatalogueSync) -> set[str]:
    """CVEs newly KEV-listed, or whose EPSS rose to 0.5 or more, during ``sync``.

    Held on the in-memory row ``sync_catalogue`` returned (not persisted); a row
    re-read from the database reports no changes.
    """
    return set(getattr(sync, "changed", set()))


def last_nvd_sync_start():
    """Start of the newest finished sync whose NVD source succeeded, or None."""
    rows = CatalogueSync.objects.filter(
        status__in=[CatalogueSync.Status.OK, CatalogueSync.Status.PARTIAL], finished_at__isnull=False
    ).order_by("-started_at")
    for row in rows.iterator():
        if "nvd" not in (row.errors or {}) and "nvd" in (row.counts or {}):
            return row.started_at
    return None
