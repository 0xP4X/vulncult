from __future__ import annotations

import time
from datetime import datetime

from django.http import HttpRequest, JsonResponse
from django.utils import timezone
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_POST, require_safe

from scanner.api_auth import (
    ApiAuthError,
    auth_error_response,
    authenticate_api_key,
    record_api_request,
)
from scanner.brief import build_assessment_brief
from scanner.compare import build_change_review
from scanner.entitlements import has_full_report
from scanner.models import Run
from scanner.orchestrator import build_orchestration
from scanner.report_access import report_for_viewer
from scanner.services import api_limiter
from scanner.views import _execute_verification, error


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
        response = JsonResponse(report_for_viewer(report, key.user))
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
            "runs": [run.to_summary() for run in rows],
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
