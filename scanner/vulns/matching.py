"""Offline matching of fingerprinted software versions to catalogue CVEs.

``check_known_vulns`` is the ``known_vulns`` scan module: it lists what the
scan fingerprinted (``software_inventory``) and emits one ``vuln_<product>``
check per product whose detected version lies in a catalogue range. Matches
are *possible* exposures from a version number, so they are always ``warn``,
never ``fail``/``confirmed``. Nothing here makes a network call except the
optional read-only gateway probe on the target's own host.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import timedelta
from typing import Any

from django.utils import timezone

from scanner.models import Advisory, AffectedRange, CatalogueSync
from scanner.vulns import fingerprint
from scanner.vulns.fingerprint import Detection
from scanner.vulns.products import PRODUCTS
from scanner.vulns.versions import in_range
from verifier import Check, Target

MODULE_ID = "known_vulns"
GATEWAY_PORTS = (443, 4443, 8443, 10443)
MAX_LISTED = 20
STALE_AFTER = timedelta(days=3)
_SEVERITIES = ("low", "medium", "high", "critical")
_UNKNOWN_SEVERITY = "medium"  # a CVE without a CVSS score yet is not assumed harmless


@dataclass
class ProductMatch:
    product_key: str
    detection: Detection
    cves: list[dict[str, Any]] = field(default_factory=list)


def _number(text: str) -> float | None:
    try:
        value = float(text)
    except (TypeError, ValueError):
        return None
    return value if value == value else None  # drop NaN


def _later(a: str, b: str) -> bool:
    """True when version a is known to be strictly later than b."""
    return in_range(a, start=b, start_inclusive=False, end=None, end_inclusive=False) is True


def _highest(versions) -> str:
    best = ""
    for v in versions:
        if v and (not best or _later(v, best)):
            best = v
    return best


def _rank_key(cve: dict[str, Any]):
    def neg(value):
        return 1.0 if value is None else -value
    return (not cve["kev"], neg(cve["epss"]), neg(cve["cvss"]), cve["cve_id"])


def match_detections(detections: list[Detection]) -> list[ProductMatch]:
    """CVEs whose affected ranges contain each versioned detection, ranked.

    One query per product key; ranges the version cannot be ordered against
    (``in_range`` → None) do not match. Retired advisories are ignored.
    """
    results: list[ProductMatch] = []
    for det in detections:
        if not det.version or not det.product_key:
            continue
        ranges = (AffectedRange.objects.filter(product_key=det.product_key)
                  .exclude(advisory__status=Advisory.Status.RETIRED)
                  .select_related("advisory"))
        hits: dict[int, dict[str, Any]] = {}
        for r in ranges:
            if not r.version_start and not r.version_end:
                continue  # an unbounded range says nothing about this version
            if in_range(det.version, start=r.version_start or None, start_inclusive=r.start_inclusive,
                        end=r.version_end or None, end_inclusive=r.end_inclusive) is not True:
                continue
            adv = r.advisory
            cve = hits.get(adv.pk)
            if cve is None:
                severity = (adv.severity or "").lower()
                hits[adv.pk] = {
                    "cve_id": adv.cve_id,
                    "title": adv.title,
                    "cvss": _number(adv.cvss_score),
                    "severity": severity if severity in _SEVERITIES else "unknown",
                    "kev": bool(adv.known_exploited),
                    "epss": _number(adv.epss_score),
                    "fixed_version": r.fixed_version or "",
                }
            else:
                cve["fixed_version"] = _highest([cve["fixed_version"], r.fixed_version])
        if hits:
            results.append(ProductMatch(det.product_key, det, sorted(hits.values(), key=_rank_key)))
    return results


def catalogue_status() -> dict[str, Any]:
    sync = CatalogueSync.latest_ok()
    if sync is None:
        return {"synced_at": None, "stale": True}
    return {"synced_at": sync.finished_at.isoformat(),
            "stale": timezone.now() - sync.finished_at > STALE_AFTER}


def _severity(cves: list[dict[str, Any]]) -> str:
    level = max(_SEVERITIES.index(c["severity"] if c["severity"] in _SEVERITIES else _UNKNOWN_SEVERITY)
                for c in cves)
    if any(c["kev"] for c in cves):
        level += 1
    return _SEVERITIES[min(level, len(_SEVERITIES) - 1)]


def _name(key: str) -> str:
    product = PRODUCTS.get(key)
    return product.name if product else key


def _recommendation(name: str, det: Detection, cves: list[dict[str, Any]], target_version: str) -> str:
    kev = sum(1 for c in cves if c["kev"])
    unfixed = sum(1 for c in cves if not c["fixed_version"])
    if target_version:
        scope = "every matched CVE with a recorded fix" if unfixed else "every matched CVE"
        text = f"Upgrade {name} to {target_version} or later, which fixes {scope}."
    else:
        text = f"Upgrade {name} to a release that fixes the matched CVEs; check the vendor's advisories."
    if target_version and unfixed:
        text += f" {unfixed} matched CVE(s) have no recorded fix version; check the vendor's advisories for those."
    if kev:
        text += f" Prioritise this: {kev} matched CVE(s) are on the CISA Known Exploited Vulnerabilities list."
    if det.confidence == "low":
        if det.source.startswith("header:"):
            text += (" The detected version is uncertain: it comes from a distribution build banner, and the"
                     " distribution may have backported fixes without changing the version number. Verify"
                     " before acting with the package changelog (for example `apt changelog <package>` or"
                     " `rpm -q --changelog <package>`) or the distribution's security advisory.")
        else:
            text += (" The detected version is uncertain: it came from an asset URL (such as a ?ver= cache"
                     " parameter) and may not be the version actually running. Confirm the deployed"
                     " version before acting.")
    return text


def _vuln_check(m: ProductMatch, catalogue: dict[str, Any]) -> Check:
    det, name = m.detection, _name(m.product_key)
    listed = m.cves[:MAX_LISTED]
    target_version = _highest(c["fixed_version"] for c in m.cves)
    kev = sum(1 for c in m.cves if c["kev"])
    summary = (f"{name} {det.version} matches {len(m.cves)} known CVE(s)"
               + (f", {kev} known to be exploited" if kev else "")
               + f". Top: {listed[0]['cve_id']}. This is based on the version number, not proven on the target.")
    return Check(
        id=f"vuln_{m.product_key}",
        title=f"{name} {det.version}: possible known vulnerabilities",
        status="warn",
        severity=_severity(m.cves),
        summary=summary,
        evidence={
            "product": m.product_key,
            "product_name": name,
            "version": det.version,
            "source": det.source,
            "confidence": det.confidence,
            "detection_evidence": det.evidence,
            "catalogue": catalogue,
            "cves": listed,
            "more": len(m.cves) - len(listed),
            "kev_count": kev,
            "recommended_version": target_version,
        },
        recommendation=_recommendation(name, det, m.cves, target_version),
        module=MODULE_ID,
        confidence=det.confidence,
    )


def _inventory_check(detections: list[Detection], catalogue: dict[str, Any]) -> Check:
    if detections:
        names = ", ".join(f"{_name(d.product_key)} {d.version}" if d.version else
                          f"{_name(d.product_key)} (version unknown)" for d in detections)
        summary = f"Identified {len(detections)} product(s): {names}."
    else:
        summary = "No known software products were identified from the scanned responses."
    if catalogue["synced_at"] is None:
        summary += " The vulnerability catalogue has not been synced yet, so no CVEs could be matched."
    elif catalogue["stale"]:
        summary += " The vulnerability catalogue is more than 3 days old; recent CVEs may be missing."
    return Check(
        id="software_inventory",
        title="Software inventory",
        status="info",
        severity="info",
        summary=summary,
        evidence={"detections": [d.to_dict() for d in detections], "catalogue": catalogue},
        recommendation=("Hide product names and versions from public responses where you can, and keep an"
                        " inventory of what you run so you can patch it when advisories appear."),
        module=MODULE_ID,
    )


def check_known_vulns(target: Target, meta: dict[str, Any], *, probe_gateways: bool = False) -> list[Check]:
    """Software inventory plus one ``vuln_<product>`` warn check per product with matching CVEs."""
    meta = dict(meta or {})
    if probe_gateways:
        pages = fingerprint.probe_gateways(target, ports=GATEWAY_PORTS)
        meta["extra_pages"] = list(meta.get("extra_pages") or []) + pages
    detections = fingerprint.detect(meta)
    catalogue = catalogue_status()
    checks = [_inventory_check(detections, catalogue)]
    checks.extend(_vuln_check(m, catalogue) for m in match_detections(detections))
    return checks
