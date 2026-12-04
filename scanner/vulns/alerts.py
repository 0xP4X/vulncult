"""Exposure alerts: tell customers when a newly exploited CVE matches software on their sites.

``evaluate_alerts`` runs after each catalogue sync with the CVEs whose
exploitation signal changed. A CVE triggers alerts when it is on the
known-exploited list (reason ``kev``) or its EPSS score is at least 0.5
(reason ``epss``). For every owner and site (lower-cased hostname of the
run target), only the latest saved run that carries a ``software_inventory``
check counts; its detections are re-matched against the catalogue. Each
(owner, hostname, CVE) is alerted at most once, ever: by email, by the
``vulnerability_alert`` webhook and in the dashboard list. Ownerless runs
never alert. When the scanning user is an active member of an organization
whose verified programme asset has that hostname, that organization's owners
and admins (teammates who can already open the report) get their own copy;
a non-member's scan alerts only its own owner.
"""
from __future__ import annotations

import logging
from typing import Any
from urllib.parse import urlsplit

from django.conf import settings
from django.contrib.auth import get_user_model
from django.core.mail import send_mail
from django.db import IntegrityError, transaction

from scanner.models import (
    Advisory, AffectedRange, ExposureAlert, Organization, OrganizationMembership, ProgrammeAsset, Run,
)
from scanner.vulns.fingerprint import Detection
from scanner.vulns.matching import _highest, match_detections
from scanner.vulns.products import PRODUCTS
from scanner.vulns.versions import in_range
from scanner.webhooks import emit_vulnerability_alert

logger = logging.getLogger(__name__)

EPSS_THRESHOLD = 0.5
INVENTORY_CHECK = "software_inventory"
_ADMIN_ROLES = (OrganizationMembership.Role.OWNER, OrganizationMembership.Role.ADMIN)


def _hostname(target: str) -> str:
    try:
        host = urlsplit(target or "").hostname
    except ValueError:
        return ""
    return (host or "").lower().strip(".")


def _epss(advisory: Advisory) -> float | None:
    try:
        value = float(advisory.epss_score)
    except (TypeError, ValueError):
        return None
    return value if value == value else None


def _reason(advisory: Advisory) -> str | None:
    if advisory.known_exploited:
        return ExposureAlert.Reason.KEV.value
    epss = _epss(advisory)
    if epss is not None and epss >= EPSS_THRESHOLD:
        return ExposureAlert.Reason.EPSS.value
    return None


def _inventory(report: Any) -> list[Detection] | None:
    """Detections from a report's software_inventory check; None when the run has no inventory."""
    if not isinstance(report, dict):
        return None
    for check in report.get("checks") or []:
        if isinstance(check, dict) and check.get("id") == INVENTORY_CHECK:
            evidence = check.get("evidence") or {}
            rows = evidence.get("detections") if isinstance(evidence, dict) else None
            return [Detection.from_dict(d) for d in rows or [] if isinstance(d, dict)]
    return None


def _latest_inventories(owner_id: int | None = None):
    """Yield (owner_id, hostname, run, detections) for the latest inventory run per owner and site.

    Runs are streamed newest first per owner with the report deferred; a report is
    loaded only for a site not yet settled, so older runs of a settled site cost nothing.
    """
    settled: set[tuple[int, str]] = set()
    runs = Run.objects.filter(owner__isnull=False)
    if owner_id is not None:
        runs = runs.filter(owner_id=owner_id)
    runs = (runs
            .order_by("owner_id", "-created_at", "id")
            .only("id", "owner_id", "target", "created_at")
            .iterator(chunk_size=500))
    for run in runs:
        host = _hostname(run.target)
        key = (run.owner_id, host)
        if not host or key in settled:
            continue
        report = Run.objects.filter(pk=run.pk).values_list("report", flat=True).first()
        detections = _inventory(report)
        if detections is None:
            continue  # this run did not fingerprint software; an older one may have
        settled.add(key)
        yield run.owner_id, host, run, detections


def exposure_sites(advisory: Advisory, owner_id: int) -> list[dict[str, Any]]:
    """The owner's sites whose latest inventory scan detected a version this advisory affects.

    Version-based and unproven: a range the version cannot be ordered against
    (``in_range`` -> None) is not a match. Sorted by hostname.
    """
    ranges = [r for r in advisory.ranges.all() if r.version_start or r.version_end]
    if not ranges:
        return []
    keys = {r.product_key for r in ranges}
    sites: list[dict[str, Any]] = []
    for _owner, host, run, detections in _latest_inventories(owner_id):
        for det in detections:
            if not det.version or det.product_key not in keys:
                continue
            fixed = [r.fixed_version for r in ranges if r.product_key == det.product_key and in_range(
                det.version, start=r.version_start or None, start_inclusive=r.start_inclusive,
                end=r.version_end or None, end_inclusive=r.end_inclusive) is True]
            if not fixed:
                continue
            sites.append({
                "hostname": host,
                "run_id": run.pk,
                "product": det.product_key,
                "version": det.version,
                "fixed_version": _highest([f for f in fixed if f]),
                "confidence": det.confidence,
                "scanned_at": run.created_at.isoformat(timespec="seconds") if run.created_at else None,
            })
    sites.sort(key=lambda s: (s["hostname"], s["product"]))
    return sites


def _programme_admins(hostname: str, scanner_id: int) -> dict[int, str]:
    """Owners/admins (user id -> organization name) to alert alongside the scanner.

    Only active organizations with a verified programme asset for ``hostname``
    *and* in which the scanning user is an active member count: their admins are teammates
    who can already open the report. A non-member's scan alerts nobody else.
    """
    org_ids = set(ProgrammeAsset.objects
                  .filter(asset__hostname__iexact=hostname, asset__verified_at__isnull=False)
                  .values_list("programme__organization_id", flat=True))
    if not org_ids:
        return {}
    member_orgs = set(OrganizationMembership.objects
                      .filter(organization_id__in=list(org_ids), user_id=scanner_id,
                              status=OrganizationMembership.Status.ACTIVE,
                              organization__status=Organization.Status.ACTIVE)
                      .values_list("organization_id", flat=True))
    admins: dict[int, str] = {}
    for uid, org_name in (OrganizationMembership.objects
                          .filter(organization_id__in=list(member_orgs), role__in=_ADMIN_ROLES,
                                  status=OrganizationMembership.Status.ACTIVE,
                                  organization__status=Organization.Status.ACTIVE)
                          .exclude(user_id=scanner_id)
                          .order_by("organization_id")
                          .values_list("user_id", "organization__name")):
        admins.setdefault(uid, org_name)
    return admins


def _product_name(key: str) -> str:
    product = PRODUCTS.get(key)
    return product.name if product else key


def _subject(advisory: Advisory, reason: str, hostname: str) -> str:
    if reason == ExposureAlert.Reason.KEV:
        return f"{advisory.cve_id} is being exploited — {hostname} may be affected"
    return f"{advisory.cve_id} is likely to be exploited — {hostname} may be affected"


def _scanner_label(user) -> str:
    name = (user.get_full_name() or "").strip() if hasattr(user, "get_full_name") else ""
    return name or user.email or user.get_username()


def _body(alert: ExposureAlert, *, product: str, version: str, fixed: str, scan_by: str = "") -> str:
    advisory = alert.advisory
    name = _product_name(product)
    if alert.reason == ExposureAlert.Reason.KEV:
        signal = "is known to be exploited in the wild"
    else:
        signal = f"has a high predicted likelihood of exploitation (EPSS {advisory.epss_score})"
    fix = (f"Upgrade {name} to {fixed} or later." if fixed
           else "No fixed version is recorded yet; check the vendor's security advisories.")
    return (
        f"{advisory.cve_id} ({advisory.title}) {signal}.\n\n"
        f"{scan_by or 'Your most recent VulnCult scan of ' + alert.hostname} detected {name} {version}, "
        f"a version this CVE affects.\n\n"
        f"Product: {name}\n"
        f"Detected version: {version}\n"
        f"Fixed version: {fixed or 'not yet recorded'}\n\n"
        f"{fix}\n\n"
        "This match is based on the version number seen during the scan; it has not been "
        "proven on the site. Confirm the version you run before acting.\n\n"
        f"Report: {settings.SITE_URL}/runs/{alert.run_id}\n"
    )


def _notify(alert: ExposureAlert, user, *, product: str, version: str, fixed: str, scan_by: str = "") -> None:
    """Email and webhook for one new alert; a failure on either never stops the remaining alerts."""
    if user.email:
        try:
            send_mail(
                _subject(alert.advisory, alert.reason, alert.hostname),
                _body(alert, product=product, version=version, fixed=fixed, scan_by=scan_by),
                settings.DEFAULT_FROM_EMAIL,
                [user.email],
                fail_silently=True,
            )
        except Exception:  # e.g. a malformed header or encoding error for this one recipient
            logger.exception("could not email exposure alert %s", alert.pk)
    try:
        emit_vulnerability_alert(alert=alert, product=product, detected_version=version, fixed_version=fixed)
    except Exception:  # a webhook queue failure must not stop the remaining alerts
        logger.exception("could not queue vulnerability_alert webhook for alert %s", alert.pk)


def evaluate_alerts(cve_ids: set[str]) -> int:
    """Create (and send) exposure alerts for the given changed CVEs; returns the number created."""
    if not cve_ids:
        return 0
    triggers: dict[str, tuple[Advisory, str]] = {}
    for advisory in (Advisory.objects.filter(cve_id__in=list(cve_ids))
                     .exclude(status=Advisory.Status.RETIRED)):
        reason = _reason(advisory)
        if reason:
            triggers[advisory.cve_id] = (advisory, reason)
    if not triggers:
        return 0
    products = set(AffectedRange.objects
                   .filter(advisory__cve_id__in=list(triggers))
                   .values_list("product_key", flat=True).distinct())
    if not products:
        return 0

    User = get_user_model()
    users: dict[int, Any] = {}
    admins_by_host: dict[tuple[str, int], dict[int, str]] = {}
    matches: dict[tuple[str, str], list[dict[str, Any]]] = {}
    created_count = 0

    for owner_id, host, run, detections in _latest_inventories():
        relevant = [d for d in detections if d.version and d.product_key in products]
        if not relevant:
            continue
        for det in relevant:
            key = (det.product_key, det.version)
            if key not in matches:
                found = match_detections([det])
                matches[key] = [c for m in found for c in m.cves if c["cve_id"] in triggers]
            hits = matches[key]
            if not hits:
                continue
            if (host, owner_id) not in admins_by_host:
                admins_by_host[(host, owner_id)] = _programme_admins(host, owner_id)
            org_admins = admins_by_host[(host, owner_id)]
            recipients = {owner_id} | set(org_admins)
            missing = [uid for uid in recipients if uid not in users]
            if missing:
                users.update((u.pk, u) for u in User.objects.filter(pk__in=missing))
            for cve in hits:
                advisory, reason = triggers[cve["cve_id"]]
                for uid in sorted(recipients):
                    user = users.get(uid)
                    if user is None or not user.is_active:
                        continue
                    try:
                        with transaction.atomic():
                            alert, created = ExposureAlert.objects.get_or_create(
                                owner_id=uid, hostname=host, advisory=advisory,
                                defaults={"run_id": run.pk, "reason": reason},
                            )
                    except IntegrityError:
                        continue  # created concurrently by another evaluation
                    if not created:
                        continue
                    created_count += 1
                    scan_by = ""
                    if uid != owner_id:
                        scanner = users.get(owner_id)
                        scan_by = (f"A recent VulnCult scan of {host} by "
                                   f"{_scanner_label(scanner) if scanner else 'a teammate'} "
                                   f"in {org_admins[uid]}")
                    _notify(alert, user, product=det.product_key, version=det.version,
                            fixed=cve.get("fixed_version") or "", scan_by=scan_by)
    return created_count
