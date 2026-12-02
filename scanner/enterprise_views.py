from __future__ import annotations

"""Enterprise account endpoints: exceptions, exports, compliance, schedules,
assets, audit log, and scheduled-scan management.

All endpoints are session-authenticated (`_current_user`), same-origin POST,
entitlement-gated, and audited.
"""

import json
from datetime import timedelta
from urllib.parse import urlsplit

from django.http import HttpRequest, HttpResponse, JsonResponse
from django.utils import timezone
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_POST, require_safe

from scanner import audit
from scanner.compliance import compliance_for_checks
from scanner.entitlements import user_entitlements
from scanner.exception_overlay import active_exceptions_for, apply_exceptions, summarize_effective
from scanner.exporters import to_csv, to_json, to_sarif
from scanner.models import (
    AuditLog,
    FindingException,
    Run,
    ScanSchedule,
)
from scanner.scheduler import (
    create_schedule,
    next_run_at,
    update_schedule,
)
from scanner.views import _payload, error, require_same_origin

MAX_EXCEPTIONS = 200
MAX_SCHEDULES = 20


def _current_user(request: HttpRequest):
    if not request.user.is_authenticated or request.user.is_staff:
        return None
    return request.user


def _hostname_of(target: str) -> str:
    try:
        return (urlsplit(target).hostname or "").lower().strip(".")
    except ValueError:
        return ""


def _require_subscriber(user):
    entitlements = user_entitlements(user)
    if not entitlements["subscriber"]:
        return None, JsonResponse(
            {
                "error": "an active subscription is required",
                "code": "subscription_required",
                "upgrade_url": "/pricing#plans",
            },
            status=403,
        )
    return entitlements, None


# ---------------------------------------------------------------------------
# Exceptions (false positives / accepted risk)
# ---------------------------------------------------------------------------

@require_safe
def exceptions_list(request: HttpRequest) -> JsonResponse:
    user = _current_user(request)
    if user is None:
        return error("sign in required", 401)
    rows = user.finding_exceptions.all().order_by("-created_at")[:MAX_EXCEPTIONS]
    return JsonResponse(
        {
            "exceptions": [row.to_public() for row in rows],
        }
    )


@require_POST
@require_same_origin
def exception_create(request: HttpRequest) -> JsonResponse:
    user = _current_user(request)
    if user is None:
        return error("sign in required", 401)
    entitlements, denial = _require_subscriber(user)
    if denial is not None:
        return denial
    if not entitlements["full_report"]:
        return error("full report access is required to manage exceptions", 403)
    if user.finding_exceptions.filter(status=FindingException.Status.ACTIVE).count() >= MAX_EXCEPTIONS:
        return error("active exception limit reached", 409)
    try:
        payload = _payload(request)
    except ValueError as exc:
        return error(str(exc), 400)

    check_id = str(payload.get("check_id") or "").strip()
    if not check_id or len(check_id) > 128:
        return error("check_id is required (max 128 chars)", 400)
    target_pattern = str(payload.get("target_pattern") or "").strip().lower()[:512]
    scope = str(payload.get("scope") or "finding")
    if scope not in {"finding", "check"}:
        return error("scope must be finding or check", 400)
    kind = str(payload.get("kind") or "false_positive")
    if kind not in {"false_positive", "accepted_risk", "remediated"}:
        return error("unknown exception kind", 400)
    reason = str(payload.get("reason") or "").strip()
    if not reason:
        return error("a reason is required for auditability", 400)
    approved_by = str(payload.get("approved_by") or "").strip()[:255]
    days_raw = payload.get("expires_in_days")
    expires_at = None
    if days_raw is not None:
        try:
            days = int(days_raw)
        except (TypeError, ValueError):
            return error("expires_in_days must be an integer", 400)
        if days < 1 or days > 365:
            return error("expires_in_days must be between 1 and 365", 400)
        expires_at = timezone.now() + timedelta(days=days)

    row = FindingException.objects.create(
        owner=user,
        created_by=user,
        check_id=check_id,
        target_pattern=target_pattern,
        scope=scope,
        kind=kind,
        reason=reason[:2000],
        approved_by=approved_by,
        expires_at=expires_at,
    )
    audit.log_audit(
        "exception_added",
        resource_type="exception",
        resource_id=str(row.id),
        actor=user,
        request=request,
        metadata={"check_id": check_id, "kind": kind, "scope": scope, "expires_at": expires_at.isoformat() if expires_at else None},
    )
    return JsonResponse({"ok": True, "exception": row.to_public()}, status=201)


@require_POST
@require_same_origin
def exception_revoke(request: HttpRequest, exception_id: int) -> JsonResponse:
    user = _current_user(request)
    if user is None:
        return error("sign in required", 401)
    row = user.finding_exceptions.filter(pk=exception_id).first()
    if row is None:
        return error("exception not found", 404)
    row.status = FindingException.Status.REVOKED
    row.revoked_at = timezone.now()
    row.save(update_fields=["status", "revoked_at"])
    audit.log_audit(
        "exception_removed",
        resource_type="exception",
        resource_id=str(row.id),
        actor=user,
        request=request,
        metadata={"check_id": row.check_id},
    )
    return JsonResponse({"ok": True, "exception": row.to_public()})


# ---------------------------------------------------------------------------
# Exports (SARIF / CSV / JSON), entitlement-gated
# ---------------------------------------------------------------------------

def _effective_report(run: Run, user) -> tuple[dict, int]:
    exceptions = active_exceptions_for(owner=user)
    report = run.report if isinstance(run.report, dict) else {}
    checks = report.get("checks") or []
    target = run.target
    effective = apply_exceptions(checks, exceptions=exceptions, owner=user, target=target)
    report = dict(report)
    report["checks"] = effective
    summary = dict(report.get("summary") or {})
    summary.update(summarize_effective(effective))
    report["summary"] = summary
    report["_effective"] = True
    return report, len(exceptions)


@require_safe
def export_report(request: HttpRequest, run_id: str, fmt: str) -> HttpResponse | JsonResponse:
    user = _current_user(request)
    if user is None:
        return error("sign in required", 401)
    entitlements, denial = _require_subscriber(user)
    if denial is not None:
        return denial
    if not entitlements["report_export"] or not entitlements["full_report"]:
        return error("report export is not available on your plan", 403)
    from scanner.views import _can_view_full_run, _run_for_viewer

    run, failure = _run_for_viewer(request, run_id)
    if failure is not None:
        return failure
    if not run.owner_id or not _can_view_full_run(run, user):
        return error("run not found", 404)

    # The author's accepted exceptions apply, so every export matches the report page.
    report, _count = _effective_report(run, run.owner)
    audit.log_audit(
        "report_exported",
        resource_type="report",
        resource_id=run.id,
        actor=user,
        request=request,
        metadata={"format": fmt},
    )
    fmt = (fmt or "").lower()
    if fmt == "sarif":
        body = json.dumps(to_sarif(report, run_id=run.id), indent=2, ensure_ascii=False)
        response = HttpResponse(body, content_type="application/sarif+json; charset=utf-8")
        response["Content-Disposition"] = f'attachment; filename="vulncult-{run.id}.sarif"'
        return response
    if fmt == "csv":
        body = to_csv(report)
        response = HttpResponse(body, content_type="text/csv; charset=utf-8")
        response["Content-Disposition"] = f'attachment; filename="vulncult-{run.id}.csv"'
        return response
    if fmt == "json":
        from scanner import ledger as security_ledger
        from scanner.models import LedgerEntry

        entry = LedgerEntry.objects.select_related("key").filter(run_id=str(run.id)).first()
        body = to_json(report, ledger=security_ledger.receipt(entry) if entry else None, exceptions_applied=_count)
        response = HttpResponse(body, content_type="application/json; charset=utf-8")
        response["Content-Disposition"] = f'attachment; filename="vulncult-{run.id}.json"'
        return response
    return error("unsupported format; use sarif, csv, or json", 400)


@require_safe
def compliance_report(request: HttpRequest, run_id: str) -> JsonResponse:
    user = _current_user(request)
    if user is None:
        return error("sign in required", 401)
    entitlements, denial = _require_subscriber(user)
    if denial is not None:
        return denial
    run = Run.objects.filter(id=run_id, owner=user).first()
    if run is None:
        return error("run not found", 404)
    report, _count = _effective_report(run, user)
    checks = report.get("checks") or []
    return JsonResponse(compliance_for_checks(checks))


# ---------------------------------------------------------------------------
# Scheduled scans
# ---------------------------------------------------------------------------

@require_safe
def schedules_list(request: HttpRequest) -> JsonResponse:
    user = _current_user(request)
    if user is None:
        return error("sign in required", 401)
    rows = user.scan_schedules.all().order_by("next_run_at")
    return JsonResponse({"schedules": [row.to_public() for row in rows]})


@require_POST
@require_same_origin
def schedule_create(request: HttpRequest) -> JsonResponse:
    user = _current_user(request)
    if user is None:
        return error("sign in required", 401)
    entitlements, denial = _require_subscriber(user)
    if denial is not None:
        return denial
    if not entitlements["full_report"]:
        return error("full report access is required to schedule scans", 403)
    if user.scan_schedules.filter(status=ScanSchedule.Status.ACTIVE).count() >= MAX_SCHEDULES:
        return error("active schedule limit reached", 409)
    try:
        payload = _payload(request)
    except ValueError as exc:
        return error(str(exc), 400)

    target = str(payload.get("target") or "").strip()
    if not target.startswith(("http://", "https://")):
        return error("target must be an http(s) url", 400)
    frequency = str(payload.get("frequency") or "daily")
    if frequency not in ScanSchedule.Frequency.values:
        return error("frequency must be daily, weekly, or monthly", 400)
    profile = str(payload.get("profile") or "full")[:32]
    modules = payload.get("modules")
    if modules is not None and not isinstance(modules, list):
        return error("modules must be a list", 400)
    path = str(payload.get("path") or "/")[:1024]

    schedule = create_schedule(
        user,
        target,
        frequency=frequency,
        profile=profile,
        modules=modules or [],
        path=path,
        authorized=True,
    )
    audit.log_audit(
        "scan_scheduled",
        resource_type="scan_schedule",
        resource_id=str(schedule.id),
        actor=user,
        request=request,
        metadata={"target": target, "frequency": frequency},
    )
    return JsonResponse({"ok": True, "schedule": schedule.to_public()}, status=201)


@require_POST
@require_same_origin
def schedule_update(request: HttpRequest, schedule_id: int) -> JsonResponse:
    user = _current_user(request)
    if user is None:
        return error("sign in required", 401)
    schedule = user.scan_schedules.filter(pk=schedule_id).first()
    if schedule is None:
        return error("schedule not found", 404)
    try:
        payload = _payload(request)
    except ValueError as exc:
        return error(str(exc), 400)

    fields: dict = {}
    if "status" in payload:
        status = str(payload.get("status"))
        if status not in ScanSchedule.Status.values:
            return error("invalid status", 400)
        fields["status"] = status
    if "frequency" in payload:
        frequency = str(payload.get("frequency"))
        if frequency not in ScanSchedule.Frequency.values:
            return error("invalid frequency", 400)
        fields["frequency"] = frequency
    if "target" in payload:
        target = str(payload.get("target") or "").strip()
        if not target.startswith(("http://", "https://")):
            return error("target must be an http(s) url", 400)
        fields["target"] = target
    if fields:
        update_schedule(schedule, **fields)
        audit.log_audit(
            "setting_changed",
            resource_type="scan_schedule",
            resource_id=str(schedule.id),
            actor=user,
            request=request,
            metadata={"fields": sorted(fields.keys())},
        )
    return JsonResponse({"ok": True, "schedule": schedule.to_public()})


@require_POST
@require_same_origin
def schedule_delete(request: HttpRequest, schedule_id: int) -> JsonResponse:
    user = _current_user(request)
    if user is None:
        return error("sign in required", 401)
    schedule = user.scan_schedules.filter(pk=schedule_id).first()
    if schedule is None:
        return error("schedule not found", 404)
    schedule.delete()
    audit.log_audit(
        "scan_schedule_deleted",
        resource_type="scan_schedule",
        resource_id=str(schedule_id),
        actor=user,
        request=request,
        metadata={"target": schedule.target, "frequency": schedule.frequency},
    )
    return JsonResponse({"ok": True})


# ---------------------------------------------------------------------------
# Audit log (own account only)
# ---------------------------------------------------------------------------

@require_safe
def audit_list(request: HttpRequest) -> JsonResponse:
    user = _current_user(request)
    if user is None:
        return error("sign in required", 401)
    entitlements, denial = _require_subscriber(user)
    if denial is not None:
        return denial
    try:
        limit = max(1, min(200, int(request.GET.get("limit", "50"))))
    except (TypeError, ValueError):
        limit = 50
    try:
        offset = max(0, int(request.GET.get("offset", "0")))
    except (TypeError, ValueError):
        offset = 0
    qs = AuditLog.objects.filter(actor_id=user.pk).order_by("-created_at")
    total = qs.count()
    rows = list(qs[offset : offset + limit])
    return JsonResponse(
        {
            "total": total,
            "limit": limit,
            "offset": offset,
            "events": [
                {
                    "id": row.id,
                    "action": row.action,
                    "resource_type": row.resource_type,
                    "resource_id": row.resource_id,
                    "ip": row.ip,
                    "created_at": row.created_at.isoformat(),
                    "metadata": row.metadata,
                }
                for row in rows
            ],
        }
    )
