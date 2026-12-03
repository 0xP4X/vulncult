"""Coverage matrix and obligation status for a compliance programme.

Status for sections VulnCult can evidence comes only from assessments that
ran on the programme's *verified* assets, were run by a member of the
organization, and actually got through (an incomplete run, such as one that
hit a firewall challenge, proves nothing). Everything else comes from the
institution's register. Nothing is cached: tier or evidence changes show at
once.
"""
from __future__ import annotations

from collections import Counter
from datetime import date, timedelta
from urllib.parse import urlsplit

from django.db.models import Q
from django.utils import timezone

from verifier import PROFILES

from scanner.models import ComplianceProgramme, OrganizationMembership, RegisterEntry, Run
from scanner.posture import assess
from scanner.regulatory.catalogue import FRAMEWORKS, Requirement, get_framework

DUE_SOON_DAYS = 7


def active_programme(organization) -> ComplianceProgramme | None:
    """The organization's programme, or None when it has none or its framework is no longer available."""
    if organization is None:
        return None
    programme = ComplianceProgramme.objects.filter(organization=organization).first()
    if programme is None or programme.framework not in FRAMEWORKS:
        return None
    return programme


def _host(target: str) -> str:
    return (urlsplit(target).hostname or target).lower()


def _verified_hosts(programme: ComplianceProgramme) -> set[str]:
    return {
        link.asset.hostname.lower()
        for link in programme.assets.select_related("asset")
        if link.asset.verified_at is not None
    }


def _complete(run: Run) -> bool:
    """The run actually got through: it has checks and posture could grade it."""
    report = run.report if isinstance(run.report, dict) else {}
    checks = report.get("checks") or []
    return bool(checks) and assess(checks)["complete"]


def evidence_runs(programme: ComplianceProgramme, requirements: list[Requirement] | None = None) -> list[Run]:
    """Complete runs of verified hosts by active members, newest first.

    With ``requirements``, stops as soon as each has its newest qualifying run,
    so long scan histories are not loaded or graded.
    """
    hosts = _verified_hosts(programme)
    if not hosts:
        return []
    members = OrganizationMembership.objects.filter(
        organization=programme.organization, status=OrganizationMembership.Status.ACTIVE
    ).values_list("user_id", flat=True)
    near = Q()
    for host in hosts:
        near |= Q(target__icontains=host)
    candidates = (
        Run.objects.filter(owner_id__in=list(members)).filter(near).defer("report").order_by("-created_at", "-id")
    )
    pending = {req.ref: req for req in requirements} if requirements is not None else None
    runs: list[Run] = []
    for run in candidates.iterator():
        if _host(run.target) not in hosts:
            continue
        matched = [] if pending is None else [ref for ref, req in pending.items() if _qualifies(run, req)]
        if pending is not None and not matched:
            continue
        if not _complete(run):
            continue
        runs.append(run)
        if pending is not None:
            for ref in matched:
                pending.pop(ref)
            if not pending:
                break
    return runs


def _qualifies(run: Run, req: Requirement) -> bool:
    """The run covered everything the requirement maps to, not just one module of it."""
    modules = set(run.modules or [])
    if not modules:
        return False
    profiles = [c.split(":", 1)[1] for c in req.check_ids if c.startswith("profile:")]
    if profiles:
        return any(name in PROFILES and set(PROFILES[name]) <= modules for name in profiles)
    return bool(req.modules) and set(req.modules) <= modules


def requirement_row(
    programme: ComplianceProgramme,
    req: Requirement,
    *,
    as_of: date,
    runs: list[Run],
    entry: RegisterEntry | None,
) -> dict:
    interval = req.frequency_days.get(programme.tier)
    automated_status = None
    last_evidence_at = None
    last_run_id = None
    next_due = None
    if req.coverage in ("automated", "partial"):
        latest = next((run for run in runs if _qualifies(run, req)), None)
        if latest is not None:
            last_evidence_at = timezone.localtime(latest.created_at).date()
            last_run_id = latest.id
        if latest is None:
            automated_status = "no_evidence"
        elif interval is None:
            automated_status = "not_scheduled"
        else:
            next_due = last_evidence_at + timedelta(days=interval)
            age = (as_of - last_evidence_at).days
            if age > interval:
                automated_status = "overdue"
            elif age > interval - DUE_SOON_DAYS:
                automated_status = "due_soon"
            else:
                automated_status = "current"
    return {
        "ref": req.ref,
        "title": req.title,
        "summary": req.summary,
        "part": req.part,
        "kind": req.kind,
        "coverage": req.coverage,
        "not_covered": req.not_covered,
        "frequency_days": interval,
        "frequency_pending": req.frequency_pending,
        "automated_status": automated_status,
        "last_evidence_at": last_evidence_at,
        "last_evidence_run_id": last_run_id,
        "next_due": next_due,
        "register_status": entry.status if entry else RegisterEntry.Status.NOT_STARTED,
        "owner": ({"id": entry.owner_id, "name": entry.owner.get_full_name() or entry.owner.email} if entry and entry.owner_id else None),
        "notes": entry.notes if entry else "",
        "last_reviewed_on": entry.last_reviewed_on if entry else None,
        "approved_by": entry.approved_by if entry else "",
        "approved_on": entry.approved_on if entry else None,
        "approval_ref": entry.approval_ref if entry else "",
        "proportionality": req.proportionality.get(programme.tier, ""),
    }


def coverage_matrix(programme: ComplianceProgramme, *, as_of: date | None = None) -> dict:
    as_of = as_of or timezone.localdate()
    framework = get_framework(programme.framework)
    runs = evidence_runs(programme, [r for r in framework.requirements if r.coverage in ("automated", "partial")])
    entries = {e.ref: e for e in programme.register.select_related("owner")}
    rows = [
        requirement_row(programme, req, as_of=as_of, runs=runs, entry=entries.get(req.ref))
        for req in sorted(framework.requirements, key=lambda r: [int(x) for x in r.ref.split(".")])
    ]
    statuses = Counter(r["automated_status"] for r in rows if r["automated_status"])
    return {
        "framework": {"id": framework.id, "name": framework.name, "version": framework.version, "source_url": framework.source_url},
        "tier": programme.tier,
        "as_of": as_of,
        "rows": rows,
        "summary": {
            "total": len(rows),
            "automated_or_partial": sum(1 for r in rows if r["coverage"] != "none"),
            "current": statuses.get("current", 0),
            "due_soon": statuses.get("due_soon", 0),
            "overdue": statuses.get("overdue", 0),
            "no_evidence": statuses.get("no_evidence", 0),
            "register": dict(Counter(r["register_status"] for r in rows)),
        },
    }
