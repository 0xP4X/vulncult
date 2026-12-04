from __future__ import annotations

import time
from datetime import datetime

from django.http import HttpRequest, JsonResponse
from django.utils import timezone
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_http_methods, require_POST, require_safe

from scanner.api_auth import (
    ApiAuthError,
    auth_error_response,
    authenticate_api_key,
    record_api_request,
)
from scanner import ledger
from scanner.brief import build_assessment_brief
from scanner.compare import build_change_review
from scanner.entitlements import has_full_report
from scanner.models import Advisory, Run
from scanner.vulns.alerts import exposure_sites
from scanner.organizations import current_membership
from scanner.regulatory.coverage import active_programme, coverage_matrix
from scanner.orchestrator import build_orchestration
from scanner.report_access import posture_for_report, report_for_viewer
from scanner.services import api_limiter
from scanner.ledger_views import entry_public
from scanner.models import LedgerEntry
from scanner.posture import assess as posture_assess
from scanner.views import _execute_verification, error


def _summary_with_grade(run: Run) -> dict:
    posture = posture_assess((run.report or {}).get("checks") or [])
    return {**run.to_summary(), "grade": posture["grade"], "score": posture["score"], "posture_headline": posture["headline"]}


def _finish(key, request, response: JsonResponse, started: float, run=None) -> JsonResponse:
    record_api_request(
        key,
        request,
        status_code=response.status_code,
        duration_ms=round((time.perf_counter() - started) * 1000),
        run=run,
    )
    return _rate_headers(key, response)


def _rate_headers(key, response: JsonResponse) -> JsonResponse:
    used = key.usage_this_month()
    response["X-RateLimit-Limit"] = str(key.monthly_limit)
    response["X-RateLimit-Remaining"] = str(max(0, key.monthly_limit - used))
    response["Cache-Control"] = "no-store"
    response["X-Robots-Tag"] = "noindex, nofollow"
    return response


@csrf_exempt
@require_POST
def verify(request: HttpRequest) -> JsonResponse:
    try:
        key = authenticate_api_key(request, scope="assess")
    except ApiAuthError as exc:
        return auth_error_response(exc)
    if not api_limiter.allow(key.prefix):
        return error("API rate limit exceeded; retry shortly", 429)

    started = time.perf_counter()
    response = _execute_verification(request, api_key=key)
    duration_ms = round((time.perf_counter() - started) * 1000)
    record_api_request(
        key,
        request,
        status_code=response.status_code,
        duration_ms=duration_ms,
        run=getattr(request, "vv_api_run", None),
    )
    return _rate_headers(key, response)


@require_safe
def run_detail(request: HttpRequest, run_id: str) -> JsonResponse:
    try:
        key = authenticate_api_key(request, scope="reports")
    except ApiAuthError as exc:
        return auth_error_response(exc)

    started = time.perf_counter()
    run = Run.objects.filter(id=run_id, owner=key.user).first()
    if run is None:
        response = error("run not found", 404)
    else:
        report = run.report
        if not report.get("orchestration"):
            report = {**report, "orchestration": build_orchestration(report)}
        payload = report_for_viewer(report, key.user)
        payload["summary"] = {**(payload.get("summary") or {}), "posture": posture_for_report(report)}
        entry = LedgerEntry.objects.filter(run_id=str(run.id)).first()
        payload["ledger"] = entry_public(entry, can_share=True) if entry else None
        response = JsonResponse(payload)
    duration_ms = round((time.perf_counter() - started) * 1000)
    record_api_request(
        key,
        request,
        status_code=response.status_code,
        duration_ms=duration_ms,
        run=run,
    )
    return _rate_headers(key, response)


@require_safe
def runs(request: HttpRequest) -> JsonResponse:
    try:
        key = authenticate_api_key(request, scope="reports")
    except ApiAuthError as exc:
        return auth_error_response(exc)

    started = time.perf_counter()
    raw_limit = request.GET.get("limit", "20")
    try:
        limit = int(raw_limit)
    except (TypeError, ValueError):
        response = error("limit must be an integer between 1 and 100", 400)
        duration_ms = round((time.perf_counter() - started) * 1000)
        record_api_request(
            key,
            request,
            status_code=response.status_code,
            duration_ms=duration_ms,
        )
        return _rate_headers(key, response)
    if limit < 1 or limit > 100:
        response = error("limit must be between 1 and 100", 400)
        duration_ms = round((time.perf_counter() - started) * 1000)
        record_api_request(
            key,
            request,
            status_code=response.status_code,
            duration_ms=duration_ms,
        )
        return _rate_headers(key, response)

    before = None
    raw_before = request.GET.get("before", "").strip()
    if raw_before:
        try:
            before = datetime.fromisoformat(raw_before.replace("Z", "+00:00"))
            if before.tzinfo is None:
                before = timezone.make_aware(before, timezone.get_current_timezone())
        except ValueError:
            response = error("before must be an ISO-8601 timestamp", 400)
            duration_ms = round((time.perf_counter() - started) * 1000)
            record_api_request(
                key,
                request,
                status_code=response.status_code,
                duration_ms=duration_ms,
            )
            return _rate_headers(key, response)

    queryset = Run.objects.filter(owner=key.user)
    if before is not None:
        queryset = queryset.filter(created_at__lt=before)
    rows = list(queryset.order_by("-created_at", "-id")[: limit + 1])
    has_more = len(rows) > limit
    rows = rows[:limit]
    response = JsonResponse(
        {
            "runs": [_summary_with_grade(run) for run in rows],
            "limit": limit,
            "next_before": (
                rows[-1].created_at.isoformat() if has_more and rows else None
            ),
        }
    )
    response["Cache-Control"] = "no-store"
    response["X-Robots-Tag"] = "noindex, nofollow"
    duration_ms = round((time.perf_counter() - started) * 1000)
    record_api_request(
        key,
        request,
        status_code=response.status_code,
        duration_ms=duration_ms,
    )
    return _rate_headers(key, response)


@require_safe
def run_brief(request: HttpRequest, run_id: str) -> JsonResponse:
    try:
        key = authenticate_api_key(request, scope="reports")
    except ApiAuthError as exc:
        return auth_error_response(exc)

    started = time.perf_counter()
    run = Run.objects.filter(id=run_id, owner=key.user).first()
    if run is None:
        response = error("run not found", 404)
    elif not has_full_report(key.user):
        response = error("an active full-report subscription is required", 402)
    else:
        response = JsonResponse(build_assessment_brief(run.report))
        response["Cache-Control"] = "no-store"
        response["X-Robots-Tag"] = "noindex, nofollow"
    duration_ms = round((time.perf_counter() - started) * 1000)
    record_api_request(
        key,
        request,
        status_code=response.status_code,
        duration_ms=duration_ms,
        run=run,
    )
    return _rate_headers(key, response)


@require_safe
def run_compare(request: HttpRequest, run_id: str, base_id: str) -> JsonResponse:
    try:
        key = authenticate_api_key(request, scope="reports")
    except ApiAuthError as exc:
        return auth_error_response(exc)

    started = time.perf_counter()
    current = Run.objects.filter(id=run_id, owner=key.user).first()
    base = Run.objects.filter(id=base_id, owner=key.user).first()
    if current is None or base is None:
        response = error("run not found", 404)
    elif not has_full_report(key.user):
        response = error("an active full-report subscription is required", 402)
    else:
        try:
            response = JsonResponse(
                build_change_review(base.report, current.report)
            )
        except ValueError as exc:
            response = error(str(exc), 400)
        else:
            response["Cache-Control"] = "no-store"
            response["X-Robots-Tag"] = "noindex, nofollow"
    duration_ms = round((time.perf_counter() - started) * 1000)
    record_api_request(
        key,
        request,
        status_code=response.status_code,
        duration_ms=duration_ms,
        run=current,
    )
    return _rate_headers(key, response)


@require_safe
def usage(request: HttpRequest) -> JsonResponse:
    try:
        key = authenticate_api_key(request)
    except ApiAuthError as exc:
        return auth_error_response(exc)
    started = time.perf_counter()
    record_api_request(
        key,
        request,
        status_code=200,
        duration_ms=round((time.perf_counter() - started) * 1000),
    )
    response = JsonResponse(
        {
            "key": key.to_public(),
            "limits": {
                "monthly_requests": key.monthly_limit,
                "used_this_month": key.usage_this_month(),
                "remaining_this_month": key.remaining_this_month(),
            },
        }
    )
    return _rate_headers(key, response)


@csrf_exempt
@require_http_methods(["GET", "POST"])
def run_receipt(request: HttpRequest, run_id: str) -> JsonResponse:
    """GET: the signed ledger receipt for a run (signed now if it never was)."""
    return _ledger_entry(request, run_id, share=False)


@csrf_exempt
@require_POST
def run_share(request: HttpRequest, run_id: str) -> JsonResponse:
    """Create (or return) the public proof link for a run."""
    return _ledger_entry(request, run_id, share=True)


def _ledger_entry(request: HttpRequest, run_id: str, *, share: bool) -> JsonResponse:
    try:
        key = authenticate_api_key(request, scope="reports")
    except ApiAuthError as exc:
        return auth_error_response(exc)
    started = time.perf_counter()
    run = Run.objects.filter(id=run_id, owner=key.user).first()
    if run is None:
        return _finish(key, request, error("run not found", 404), started)
    entry = LedgerEntry.objects.select_related("key").filter(run_id=str(run.id)).first() or ledger.record_run(run)
    if entry is None:
        return _finish(key, request, error("This report could not be signed. Try again.", 503), started, run)
    if share and not entry.share_token:
        entry.share_token = ledger.new_share_token()
        entry.shared_at = timezone.now()
        entry.save(update_fields=["share_token", "shared_at"])
    response = JsonResponse({"entry": entry_public(entry, can_share=True), "receipt": ledger.receipt(entry)})
    response["Cache-Control"] = "no-store"
    return _finish(key, request, response, started, run)


@require_safe
def advisory_exposure(request: HttpRequest, cve_id: str) -> JsonResponse:
    """Which of the key owner's sites run a version this CVE affects (version-based, unproven)."""
    try:
        key = authenticate_api_key(request, scope="reports")
    except ApiAuthError as exc:
        return auth_error_response(exc)
    started = time.perf_counter()
    advisory = Advisory.objects.filter(cve_id__iexact=cve_id).first()
    if advisory is None:
        response = error("advisory not found", 404)
    elif not has_full_report(key.user):
        response = error("an active full-report subscription is required", 402)
    else:
        response = JsonResponse({"cve_id": advisory.cve_id, "sites": exposure_sites(advisory, key.user.pk)})
    return _finish(key, request, response, started)


@require_safe
def compliance(request: HttpRequest) -> JsonResponse:
    """Compliance coverage matrix for the key owner's organization."""
    try:
        key = authenticate_api_key(request, scope="reports")
    except ApiAuthError as exc:
        return auth_error_response(exc)
    started = time.perf_counter()
    membership = current_membership(key.user)
    programme = active_programme(membership.organization) if membership else None
    if programme is None:
        return _finish(key, request, error("No compliance programme yet.", 404), started)
    return _finish(key, request, JsonResponse(coverage_matrix(programme)), started)
