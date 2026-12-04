from __future__ import annotations

from functools import lru_cache

import hashlib
import json
import logging
import mimetypes
import threading
import time
from datetime import timedelta
from functools import wraps
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlsplit

from django.conf import settings
from django.core.cache import cache
from django.core.exceptions import ValidationError
from django.core.validators import validate_email
from django.db import DatabaseError
from django.db.models import Case, Count, F, FloatField, IntegerField, Q, Value, When
from django.db.models.functions import Cast
from django.http import FileResponse, Http404, HttpRequest, HttpResponse, JsonResponse
from django.utils import timezone
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_POST, require_safe

from scanner.brief import build_assessment_brief
from scanner.documents import (
    DocumentNotFound,
    list_categories,
    list_documents,
    render_document,
)
from scanner.entitlements import has_full_report, has_report_export, user_entitlements
from scanner.legal import LegalDocumentNotFound, list_legal_documents, render_legal_document
from scanner.models import Advisory, CatalogueSync, ConsentRecord, Lead, Plan, Run, TrafficEvent
from scanner.openapi import build_openapi_schema
from scanner.orchestrator import build_orchestration
from scanner.orchestrator_optimized import run_verification_optimized
from verifier import run_verification as verifier_run_verification

# Alias for backward compatibility with tests
run_verification = run_verification_optimized
from scanner.report_access import report_for_viewer
from scanner.report_pdf import render_report_pdf
from scanner.services import (
    event_limiter,
    lead_limiter,
    list_runs,
    rate_limiter,
    save_run,
    scan_semaphore,
    search_runs,
)
from scanner.telemetry import analytics_allowed, record_event
from scanner.performance import get_health_metrics, export_prometheus_metrics
from verifier import (
    MODULE_CATALOG,
    PROFILES,
    ScopeError,
)

logger = logging.getLogger(__name__)


def error(message: str, status: int, *, code: str = "", **extra: Any) -> JsonResponse:
    payload: dict[str, Any] = {"error": message}
    if code:
        payload["code"] = code
    payload.update(extra)
    response = JsonResponse(payload, status=status)
    # Add rate limit headers for 429 responses
    if status == 429:
        response.headers["Retry-After"] = "60"
        response.headers["X-RateLimit-Limit"] = "10"
        response.headers["X-RateLimit-Remaining"] = "0"
    return response


def _attestation_reference(user, target: str) -> str:
    subject = f"user-{user.pk}" if user else "guest"
    stamp = timezone.now().strftime("%Y%m%dT%H%M%SZ")
    digest = hashlib.sha256(f"{target}:{time.time()}".encode("utf-8", "replace")).hexdigest()[:10]
    return f"attestation-{subject}-{stamp}-{digest}"


@csrf_exempt
def api_not_found(request: HttpRequest, path: str = "") -> JsonResponse:
    return error("endpoint not found", 404)


def _track(request: HttpRequest, **fields: Any) -> None:
    """Write analytics only when the visitor has opted in."""
    if not analytics_allowed(request):
        return
    fields.setdefault("visitor", getattr(request, "vv_visitor_hash", ""))
    fields.setdefault("referrer", request.META.get("HTTP_REFERER", "")[:255])
    fields.setdefault("user_agent", request.META.get("HTTP_USER_AGENT", ""))
    record_event(**fields)


def require_same_origin(view: Callable) -> Callable:
    """Reject browser POSTs whose Origin/Referer does not match this host."""

    @wraps(view)
    def wrapper(request: HttpRequest, *args, **kwargs):
        source = request.META.get("HTTP_ORIGIN") or request.META.get("HTTP_REFERER")
        if source:
            try:
                source_host = urlsplit(source).netloc.lower()
            except ValueError:
                return error("invalid request origin", 403)
            if source_host and source_host != request.get_host().lower():
                return error("cross-origin request rejected", 403)
        return view(request, *args, **kwargs)

    return wrapper


@lru_cache(maxsize=1)
def _template_cves() -> frozenset[str]:
    """CVE ids that a shipped proof-of-concept template can confirm."""
    from scanner.exploit_templates import load_templates

    cves = set()
    for template in load_templates():
        cve = str((template.metadata or {}).get("cve") or (template.info or {}).get("cve") or "").strip().upper()
        if cve.startswith("CVE-"):
            cves.add(cve)
    return frozenset(cves)


def _coverage_aggregates() -> dict:
    """Aggregate expressions for what VulnCult can test, computed from the data itself.

    version_detectable: CVEs with version ranges for software VulnCult fingerprints
    (reported as possible, not proven). proof_checks: CVEs a safe template can
    confirm. with_checks: any of those, or an advisory linked to a check id.
    kev_detectable: known-exploited CVEs among with_checks. All in one query.
    """
    proof = Q(cve_id__in=_template_cves())
    ranged = Q(ranges__isnull=False)
    linked = ~Q(check_id="")
    detectable = ranged | proof | linked
    return {
        "version_detectable": Count("pk", filter=ranged, distinct=True),
        "proof_checks": Count("pk", filter=proof, distinct=True),
        "with_checks": Count("pk", filter=detectable, distinct=True),
        "kev_detectable": Count("pk", filter=Q(known_exploited=True) & (ranged | proof), distinct=True),
    }


ADVISORY_SORTS = ("newest", "oldest", "cvss", "epss", "severity", "exploited")
_SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1}


def _score(field: str):
    """A text score column as a number; anything not numeric becomes NULL (sorted last).

    Postgres refuses to cast non-numeric text, so only numeric-looking values are cast.
    """
    return Case(
        When(**{f"{field}__regex": r"^[0-9]+(\.[0-9]+)?$"}, then=Cast(field, FloatField())),
        default=Value(None, output_field=FloatField()),
        output_field=FloatField(),
    )


def _sorted_advisories(queryset, sort: str):
    severity_rank = Case(
        *[When(severity=name, then=Value(rank)) for name, rank in _SEVERITY_RANK.items()],
        default=Value(0),
        output_field=IntegerField(),
    )
    cvss = _score("cvss_score")
    epss = _score("epss_score")
    if sort == "oldest":
        return queryset.order_by(F("published").asc(nulls_last=True), "cve_id")
    if sort == "cvss":
        return queryset.order_by(cvss.desc(nulls_last=True), F("published").desc(nulls_last=True), "cve_id")
    if sort == "epss":
        return queryset.order_by(epss.desc(nulls_last=True), cvss.desc(nulls_last=True), "cve_id")
    if sort == "severity":
        return queryset.order_by(severity_rank.desc(), cvss.desc(nulls_last=True), F("published").desc(nulls_last=True), "cve_id")
    if sort == "exploited":
        return queryset.order_by(
            F("known_exploited").desc(),
            F("exploit_added").desc(nulls_last=True),
            cvss.desc(nulls_last=True),
            F("published").desc(nulls_last=True),
            "cve_id",
        )
    return queryset.order_by(F("published").desc(nulls_last=True), "cve_id")


@require_safe
def advisories(request: HttpRequest) -> JsonResponse:
    queryset = Advisory.objects.all()
    status = request.GET.get("status", "").strip()
    severity = request.GET.get("severity", "").strip().lower()
    query = request.GET.get("q", "").strip()
    known_exploited = request.GET.get("known_exploited", "").strip().lower()
    has_check = request.GET.get("has_check", "").strip().lower()
    if status:
        queryset = queryset.filter(status=status)
    if severity:
        queryset = queryset.filter(severity=severity)
    if query:
        queryset = queryset.filter(
            Q(cve_id__icontains=query)
            | Q(title__icontains=query)
            | Q(description__icontains=query)
            | Q(products__icontains=query)
        )
    if known_exploited in {"1", "true", "yes"}:
        queryset = queryset.filter(known_exploited=True)
    elif known_exploited in {"0", "false", "no"}:
        queryset = queryset.filter(known_exploited=False)
    if has_check in {"1", "true", "yes"}:
        queryset = queryset.exclude(check_id="")
    elif has_check in {"0", "false", "no"}:
        queryset = queryset.filter(check_id="")

    sort = request.GET.get("sort", "newest").strip().lower() or "newest"
    if sort not in ADVISORY_SORTS:
        return error(f"sort must be one of: {', '.join(ADVISORY_SORTS)}", 400)
    queryset = _sorted_advisories(queryset, sort)

    try:
        limit = min(max(1, int(request.GET.get("limit", "50"))), 200)
        offset = max(0, int(request.GET.get("offset", "0")))
    except ValueError:
        return error("limit and offset must be integers", 400)
    total = queryset.count()
    rows = queryset[offset : offset + limit]
    aggregates = Advisory.objects.aggregate(
        total=Count("pk", distinct=True),
        kev_total=Count("pk", filter=Q(known_exploited=True), distinct=True),
        check_ready=Count("pk", filter=Q(status=Advisory.Status.CHECK_READY), distinct=True),
        lab_verified=Count("pk", filter=Q(status=Advisory.Status.LAB_VERIFIED), distinct=True),
        **_coverage_aggregates(),
    )
    severity_counts = {
        row["severity"]: row["count"]
        for row in Advisory.objects.values("severity").annotate(count=Count("cve_id"))
    }
    return JsonResponse(
        {
            "count": total,
            "limit": limit,
            "offset": offset,
            "stats": {
                "total": aggregates["total"],
                "known_exploited": aggregates["kev_total"],
                "with_checks": aggregates["with_checks"],
                "version_detectable": aggregates["version_detectable"],
                "proof_checks": aggregates["proof_checks"],
                "kev_detectable": aggregates["kev_detectable"],
                "check_ready": aggregates["check_ready"],
                "lab_verified": aggregates["lab_verified"],
                "severity_counts": severity_counts,
            },
            "results": [advisory.to_summary() for advisory in rows],
        }
    )


@require_safe
def advisory_detail(request: HttpRequest, cve_id: str) -> JsonResponse:
    # CVE ids are stored upper-case; accept any case, as the v1 API does.
    advisory = Advisory.objects.filter(cve_id__iexact=cve_id.strip()).first()
    if advisory is None:
        return error("advisory not found", 404)
    payload = advisory.to_detail()
    user = request.user
    if user.is_authenticated and has_full_report(user):
        from scanner.vulns.alerts import exposure_sites
        payload["my_sites"] = exposure_sites(advisory, user.pk)
        response = JsonResponse(payload)
        response["Cache-Control"] = "private, no-store"
        return response
    return JsonResponse(payload)


def client_address(request: HttpRequest) -> str:
    remote = request.META.get("REMOTE_ADDR") or "unknown"
    if settings.TRUST_PROXY:
        forwarded = request.META.get("HTTP_X_FORWARDED_FOR", "").split(",")[0].strip()
        if forwarded:
            return forwarded
    return remote


CATALOGUE_STALE_AFTER = timedelta(days=3)


def catalogue_health() -> dict:
    """When the vulnerability catalogue last refreshed (ok or partial), in one query."""
    try:
        latest = CatalogueSync.latest_ok()
    except DatabaseError:
        logger.exception("health: catalogue sync lookup failed")
        return {"synced_at": None, "stale": True}
    synced_at = latest.finished_at if latest else None
    return {
        "synced_at": synced_at.isoformat(timespec="seconds") if synced_at else None,
        "stale": synced_at is None or timezone.now() - synced_at > CATALOGUE_STALE_AFTER,
    }


@require_safe
def health(request: HttpRequest) -> JsonResponse:
    """Basic health check - always returns 200 if the app is running."""
    from scanner.performance import check_dependencies

    # Check dependencies if detailed health check requested
    detailed = request.GET.get("detailed", "").lower() in ("1", "true", "yes")
    dependencies = check_dependencies() if detailed else None

    response_data = {
        "ok": True,
        "service": settings.SERVICE_NAME,
        "version": settings.SERVICE_VERSION,
        "time": timezone.now().isoformat(timespec="seconds"),
        "profiles": list(PROFILES),
        "modules": [module["id"] for module in MODULE_CATALOG],
        "catalogue": catalogue_health(),
    }
    if dependencies:
        response_data["dependencies"] = dependencies
        # Return 503 if any dependency is unhealthy
        if dependencies["status"] != "healthy":
            return JsonResponse(response_data, status=503)

    return JsonResponse(response_data)


@require_safe
def health_metrics(request: HttpRequest) -> JsonResponse:
    """Health check with performance metrics."""
    return JsonResponse(get_health_metrics())


@require_safe
def prometheus_metrics(request: HttpRequest) -> HttpResponse:
    """Prometheus metrics endpoint."""
    return HttpResponse(
        export_prometheus_metrics(),
        content_type="text/plain; version=0.0.4; charset=utf-8",
    )


@require_safe
def modules(request: HttpRequest) -> JsonResponse:
    return JsonResponse({"profiles": PROFILES, "modules": MODULE_CATALOG})

@require_safe
def openapi_schema(request: HttpRequest) -> JsonResponse:
    servers = [request.build_absolute_uri("/").rstrip("/")]
    response = JsonResponse(
        build_openapi_schema(servers),
        json_dumps_params={"ensure_ascii": False, "indent": 2},
    )
    response["Cache-Control"] = "public, max-age=300"
    return response


@require_safe
def docs(request: HttpRequest) -> JsonResponse:
    return JsonResponse(
        {"categories": list_categories(), "documents": list_documents()},
        safe=False,
    )


@require_safe
def legal_documents(request: HttpRequest) -> JsonResponse:
    return JsonResponse(
        {"version": settings.LEGAL_VERSION, "documents": list_legal_documents()},
        json_dumps_params={"ensure_ascii": False},
    )


@require_safe
def legal_document(request: HttpRequest, slug: str) -> JsonResponse:
    try:
        return JsonResponse(
            render_legal_document(slug),
            json_dumps_params={"ensure_ascii": False},
        )
    except LegalDocumentNotFound:
        return error("legal document not found", 404)


@require_safe
def robots_txt(request: HttpRequest) -> HttpResponse:
    body = "\n".join(
        [
            "User-agent: *",
            "Disallow: /admin/",
            "Disallow: /api/",
            "Disallow: /runs/",
            "",
        ]
    )
    return HttpResponse(body, content_type="text/plain; charset=utf-8")


@require_safe
def security_txt(request: HttpRequest) -> HttpResponse:
    from datetime import datetime, timezone as dt_timezone
    expires = datetime(2027, 10, 23, 0, 0, 0, tzinfo=dt_timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")[:-3] + "Z"
    body = "\n".join(
        [
            f"Contact: mailto:{settings.SECURITY_EMAIL}",
            f"Expires: {expires}",
            "Preferred-Languages: en",
            f"Canonical: {request.build_absolute_uri('/.well-known/security.txt')}",
            f"Policy: {request.build_absolute_uri('/legal/disclosure')}",
            "",
        ]
    )
    return HttpResponse(body, content_type="text/plain; charset=utf-8")


@require_safe
def doc_detail(request: HttpRequest, name: str) -> JsonResponse:
    try:
        return JsonResponse(render_document(name))
    except DocumentNotFound:
        return error("document not found", 404)


def _payload(request: HttpRequest) -> dict[str, Any]:
    try:
        data = json.loads(request.body or b"{}")
    except (TypeError, ValueError, UnicodeDecodeError) as exc:
        raise ValueError("invalid JSON body") from exc
    if not isinstance(data, dict):
        raise ValueError("JSON body must be an object")
    return data


@require_safe
def plans(request: HttpRequest) -> JsonResponse:
    rows = Plan.objects.filter(is_active=True)
    return JsonResponse({"plans": [plan.to_public() for plan in rows]})


@csrf_exempt
@require_POST
@require_same_origin
def create_lead(request: HttpRequest) -> JsonResponse:
    remote = client_address(request)
    if not lead_limiter.allow(remote):
        return error("too many requests; try again later", 429)
    try:
        payload = _payload(request)
    except ValueError as exc:
        return error(str(exc), 400)
    if str(payload.get("website") or "").strip():
        return JsonResponse({"ok": True, "message": "Request received."}, status=201)

    name = str(payload.get("name") or "").strip()
    email = str(payload.get("email") or "").strip()
    company = str(payload.get("company") or "").strip()
    role = str(payload.get("role") or "").strip()
    message = str(payload.get("message") or "").strip()
    source = str(payload.get("source") or "pricing").strip()[:64] or "pricing"
    plan_slug = str(payload.get("plan") or "").strip()
    consent = bool(payload.get("consent", False))

    if not name or len(name) > 150:
        return error("a contact name is required", 400)
    if not email or len(email) > 254:
        return error("a work email is required", 400)
    try:
        validate_email(email)
    except ValidationError:
        return error("enter a valid email address", 400)
    if len(company) > 200 or len(role) > 120:
        return error("company or role is too long", 400)
    if len(message) > 2000:
        return error("message is limited to 2000 characters", 400)
    if not consent:
        return error("consent is required before we contact you", 400)

    plan = None
    if plan_slug:
        plan = Plan.objects.filter(slug=plan_slug, is_active=True).first()
        if plan is None:
            return error("unknown plan", 400)

    lead = Lead.objects.create(
        name=name,
        email=email,
        company=company,
        role=role,
        plan=plan,
        source=source,
        message=message,
        consent=True,
        consent_version=settings.LEGAL_VERSION,
        consent_at=timezone.now(),
    )
    _track(request,
        kind=TrafficEvent.Kind.EVENT,
        event_name="lead_submitted",
        path="/api/leads",
        method="POST",
        status_code=201,
        visitor=getattr(request, "vv_visitor_hash", ""),
        referrer=request.META.get("HTTP_REFERER", "")[:255],
        user_agent=request.META.get("HTTP_USER_AGENT", ""),
        label=plan.name if plan else source,
        metadata={"plan": plan.slug if plan else "", "source": source, "lead_id": lead.id},
    )
    return JsonResponse(
        {"ok": True, "message": "Request received. We will follow up by email."},
        status=201,
    )


EVENT_NAMES = {
    "cta_click",
    "checkout_click",
    "lead_form_open",
    "pricing_view",
    "report_upgrade_click",
}


@csrf_exempt
@require_POST
@require_same_origin
def track_event(request: HttpRequest) -> JsonResponse:
    if settings.ANALYTICS_REQUIRE_CONSENT and request.COOKIES.get("vv_consent") != "analytics":
        return JsonResponse({"ok": True, "recorded": False}, status=202)
    remote = client_address(request)
    if not event_limiter.allow(remote):
        return error("too many events", 429)
    try:
        payload = _payload(request)
    except ValueError as exc:
        return error(str(exc), 400)
    name = str(payload.get("name") or "").strip()
    if name not in EVENT_NAMES:
        return error("unknown event", 400)
    label = str(payload.get("label") or "").strip()[:120]
    path = str(payload.get("path") or "/").strip()[:512]
    if not path.startswith("/"):
        path = "/"
    _track(request,
        kind=TrafficEvent.Kind.EVENT,
        event_name=name,
        path=path,
        method="POST",
        status_code=202,
        visitor=getattr(request, "vv_visitor_hash", ""),
        referrer=request.META.get("HTTP_REFERER", "")[:255],
        user_agent=request.META.get("HTTP_USER_AGENT", ""),
        label=label,
    )
    return JsonResponse({"ok": True}, status=202)


@csrf_exempt
@require_POST
@require_same_origin
def consent(request: HttpRequest) -> JsonResponse:
    try:
        payload = _payload(request)
    except ValueError as exc:
        return error(str(exc), 400)
    analytics = payload.get("analytics") is True
    user = request.user if request.user.is_authenticated else None
    ConsentRecord.objects.create(
        user=user,
        email=(getattr(user, "email", "") or "")[:254],
        visitor_hash=getattr(request, "vv_visitor_hash", "")[:64],
        kind=ConsentRecord.Kind.ANALYTICS,
        granted=analytics,
        version=settings.LEGAL_VERSION,
        user_agent=request.META.get("HTTP_USER_AGENT", "")[:255],
    )
    response = JsonResponse({"ok": True, "analytics": analytics})
    value = "analytics" if analytics else "essential"
    max_age = settings.ANALYTICS_CONSENT_DAYS * 24 * 60 * 60
    response.set_cookie(
        "vv_consent",
        value,
        max_age=max_age,
        httponly=True,
        samesite="Lax",
        secure=request.is_secure(),
        path="/",
    )
    if not analytics:
        response.delete_cookie("vv_vid", path="/")
    return response


_free_scan_memory: dict[str, float] = {}
_free_scan_lock = threading.Lock()


def _free_scan_cache_key(request: HttpRequest) -> str:
    remote = client_address(request)
    digest = hashlib.sha256(remote.encode("utf-8")).hexdigest()[:32]
    return f"vv_free_scan:{digest}"


def _free_scan_guard_key(request: HttpRequest, viewer) -> str:
    if viewer is not None and getattr(viewer, "pk", None):
        return f"vv_free_scan_guard:user:{viewer.pk}"
    return f"{_free_scan_cache_key(request)}:guard"


def _free_scan_guard_acquire(cache_key: str) -> bool:
    try:
        return bool(
            cache.add(
                cache_key,
                1,
                max(300, int(getattr(settings, "FREE_SCAN_GUARD_SECONDS", 300))),
            )
        )
    except Exception:
        logger.exception("free scan guard unavailable")
        return True


def _free_scan_guard_release(cache_key: str) -> None:
    if not cache_key:
        return
    try:
        cache.delete(cache_key)
    except Exception:
        logger.exception("free scan guard release failed")


def _free_scan_used_at(cache_key: str) -> float | None:
    try:
        value = cache.get(cache_key)
        if value is not None:
            return float(value)
    except Exception:
        logger.exception("free scan cache read failed; using process memory")
    with _free_scan_lock:
        return _free_scan_memory.get(cache_key)


def _free_scan_mark(cache_key: str, used_at: float) -> None:
    try:
        cache.set(
            cache_key,
            used_at,
            int(getattr(settings, "FREE_SCAN_WINDOW", 24 * 60 * 60)),
        )
    except Exception:
        logger.exception("free scan cache write failed; using process memory")
    with _free_scan_lock:
        _free_scan_memory[cache_key] = used_at
        if len(_free_scan_memory) > 2048:
            cutoff = used_at - int(getattr(settings, "FREE_SCAN_WINDOW", 24 * 60 * 60))
            for key, value in list(_free_scan_memory.items()):
                if value < cutoff:
                    _free_scan_memory.pop(key, None)


def _free_scan_retry_after(request: HttpRequest, viewer) -> int:
    limit = max(1, int(getattr(settings, "FREE_SCAN_LIMIT", 1)))
    window = max(1, int(getattr(settings, "FREE_SCAN_WINDOW", 24 * 60 * 60)))
    now = timezone.now()
    if viewer is not None and getattr(viewer, "pk", None):
        recent = Run.objects.filter(
            owner=viewer,
            created_at__gte=now - timedelta(seconds=window),
        ).order_by("created_at")
        if recent.count() < limit:
            return 0
        oldest = recent.first()
        if oldest is None:
            return 0
        remaining = (oldest.created_at + timedelta(seconds=window) - now).total_seconds()
        return max(1, int(remaining))
    used_at = _free_scan_used_at(_free_scan_cache_key(request))
    if used_at is None:
        return 0
    remaining = window - (time.time() - used_at)
    return max(1, int(remaining)) if remaining > 0 else 0


def _execute_verification(request: HttpRequest, *, api_key=None) -> JsonResponse:
    remote = client_address(request)
    track_path = "/api/v1/verify" if api_key is not None else "/api/verify"
    if api_key is None and not rate_limiter.allow(remote):
        return error("rate limit exceeded; wait a minute and retry", 429)
    try:
        payload = _payload(request)
    except ValueError as exc:
        return error(str(exc), 400)
    target = str(payload.get("target", "")).strip()
    path = str(payload.get("path", "/")).strip() or "/"
    probe_path = str(payload.get("probe_path", "")).strip() or path
    authorized = bool(payload.get("authorized", False))
    authorization_reference = str(payload.get("authorization_reference", "")).strip()[:200]
    authorization_contact = str(payload.get("authorization_contact", "")).strip()[:200]
    configured_scope = getattr(settings, "VERIFIER_SCOPE", "configured")
    requested_scope = str(payload.get("scope", "")).strip().lower()
    if requested_scope and requested_scope != configured_scope:
        return error("invalid scope", 400)
    scope = configured_scope
    profile = str(payload.get("profile", "full")).strip().lower() or "full"
    if profile not in PROFILES:
        return error("invalid profile", 400)
    known_modules = {str(module["id"]) for module in MODULE_CATALOG}
    raw_modules = payload.get("modules")
    modules = None
    if raw_modules is not None:
        if not isinstance(raw_modules, list) or not raw_modules:
            return error("modules must be a non-empty list", 400)
        modules = [str(item).strip().lower() for item in raw_modules if str(item).strip()]
        if not modules:
            return error("modules must be a non-empty list", 400)
        unknown = sorted(set(modules) - known_modules)
        if unknown:
            return error(f"unknown module(s): {', '.join(unknown)}", 400)
    legacy_module = str(payload.get("module", "")).strip().lower()
    if legacy_module and legacy_module != "all" and not modules:
        if legacy_module not in known_modules:
            return error(f"unknown module(s): {legacy_module}", 400)
        modules = [legacy_module]
    viewer = (
        api_key.user
        if api_key is not None
        else request.user if request.user.is_authenticated else None
    )
    if api_key is None and authorized and not authorization_reference:
        authorization_reference = _attestation_reference(viewer, target)
    entitlements = user_entitlements(viewer)
    free_scan = not entitlements["full_report"]
    free_scan_guard = ""
    if free_scan:
        free_scan_guard = _free_scan_guard_key(request, viewer)
        if not _free_scan_guard_acquire(free_scan_guard):
            return error(
                "a free scan is already in progress; retry shortly",
                429,
                code="free_scan_in_progress",
                retry_after=5,
                upgrade_url="/pricing",
            )
        retry_after = _free_scan_retry_after(request, viewer)
        if retry_after:
            _free_scan_guard_release(free_scan_guard)
            hours = max(1, round(int(getattr(settings, "FREE_SCAN_WINDOW", 86400)) / 3600))
            return error(
                f"Your free plan includes {getattr(settings, 'FREE_SCAN_LIMIT', 1)} limited check every {hours} hours. Upgrade for full assessments.",
                429,
                code="free_scan_limit",
                retry_after=retry_after,
                upgrade_url="/pricing",
            )
        profile = "free"
        modules = list(getattr(settings, "FREE_SCAN_MODULES", ("headers", "cookies")))
    if not scan_semaphore.acquire(blocking=False):
        _free_scan_guard_release(free_scan_guard)
        return error("another verification is running; retry shortly", 429)
    _track(
        request,
        kind=TrafficEvent.Kind.EVENT,
        event_name="scan_started",
        path=track_path,
        method="POST",
        status_code=202,
        visitor=getattr(request, "vv_visitor_hash", ""),
        referrer=request.META.get("HTTP_REFERER", "")[:255],
        user_agent=request.META.get("HTTP_USER_AGENT", ""),
        label=profile,
        metadata={"profile": profile, "scope": scope},
    )
    try:
        auth_cookies = payload.get("auth_cookies")
        auth_headers = payload.get("auth_headers")
        auth_basic = payload.get("auth_basic")
        auth_bearer = payload.get("auth_bearer")

        result = run_verification(
            target,
            path=path,
            probe_path=probe_path,
            authorized=authorized,
            authorization_reference=authorization_reference,
            enable_lab_proof=False,
            scope=scope,
            profile=profile,
            modules=modules,
            auth_cookies=auth_cookies,
            auth_headers=auth_headers,
            auth_basic=auth_basic,
            auth_bearer=auth_bearer,
        )
        result["authorization"] = {
            "attested": True,
            "reference": authorization_reference,
            "contact": authorization_contact,
            "attested_at": timezone.now().isoformat(timespec="seconds"),
            "policy_version": settings.LEGAL_VERSION,
        }
        result["orchestration"] = build_orchestration(result)
        stored = (
            report_for_viewer(result, viewer)
            if free_scan and viewer is None
            else result
        )
        saved = save_run(stored, owner=viewer)
        request.vv_api_run = saved
        if free_scan and viewer is None:
            _free_scan_mark(_free_scan_cache_key(request), time.time())
        summary = result.get("summary") or {}
        _track(
            request,
            kind=TrafficEvent.Kind.EVENT,
            event_name="scan_completed",
            path=track_path,
            method="POST",
            status_code=200,
            visitor=getattr(request, "vv_visitor_hash", ""),
            user_agent=request.META.get("HTTP_USER_AGENT", ""),
            label=str(summary.get("risk") or "info"),
            metadata={
                "profile": profile,
                "risk": summary.get("risk"),
                "findings": (summary.get("counts") or {}).get("affected", 0),
                "run_id": result.get("id"),
                "free_scan": free_scan,
            },
        )
        return JsonResponse(report_for_viewer(result, viewer))
    except ScopeError as exc:
        return error(str(exc), 400)
    except ValueError as exc:
        return error(str(exc), 400)
    except Exception:
        logger.exception("verification failed for target %s", target)
        _track(
            request,
            kind=TrafficEvent.Kind.EVENT,
            event_name="scan_failed",
            path=track_path,
            method="POST",
            status_code=500,
            visitor=getattr(request, "vv_visitor_hash", ""),
            user_agent=request.META.get("HTTP_USER_AGENT", ""),
            label=profile,
            metadata={"profile": profile},
        )
        detail = "verification failed; see server logs" if not settings.DEBUG else "verification failed"
        return error(detail, 500)
    finally:
        scan_semaphore.release()
        _free_scan_guard_release(free_scan_guard)


@csrf_exempt
@require_POST
@require_same_origin
def verify(request: HttpRequest) -> JsonResponse:
    return _execute_verification(request)


@require_safe
def runs(request: HttpRequest) -> JsonResponse:
    if not request.user.is_staff:
        return error("authentication required", 403)
    return JsonResponse(list_runs(), safe=False)


@require_safe
def search(request: HttpRequest) -> JsonResponse:
    """Search over assessment reports.

    Uses OpenSearch when enabled; otherwise searches saved runs in the database.
    """
    query = request.GET.get("q", "").strip()
    if not query:
        return error("a search term is required", 400, code="missing_query")
    try:
        limit = min(max(1, int(request.GET.get("limit", "20"))), 50)
        offset = max(0, int(request.GET.get("offset", "0")))
    except ValueError:
        return error("limit and offset must be integers", 400)
    viewer = request.user if request.user.is_authenticated else None
    staff = bool(viewer and viewer.is_staff)
    result = search_runs(
        query,
        owner_id=viewer.pk if viewer else None,
        staff=staff,
        limit=limit,
        offset=offset,
    )
    if result.get("error") and not result.get("results"):
        return error(result["error"], 503, code="search_unavailable")
    return JsonResponse(
        {
            "query": query,
            "total": result.get("total", 0),
            "limit": limit,
            "offset": offset,
            "results": result.get("results", []),
        }
    )


def _run_for_viewer(request: HttpRequest, run_id: str) -> tuple[Run | None, JsonResponse | None]:
    run = Run.objects.filter(id=run_id).first()
    if run is None:
        return None, error("run not found", 404)
    if run.owner_id:
        user = request.user
        if not user.is_authenticated:
            return None, error("run not found", 404)
        if not user.is_staff and user.pk != run.owner_id and not _is_teammate(user, run.owner_id):
            return None, error("run not found", 404)
    return run, None


def _is_teammate(user, owner_id) -> bool:
    """Members of the same organization can open each other's reports."""
    from scanner.organizations import is_teammate

    return is_teammate(user, owner_id)


def _can_view_full_run(run: Run, user) -> bool:
    if getattr(user, "is_staff", False):
        return True
    if not (run.owner_id and getattr(user, "is_authenticated", False)):
        return False
    return user.pk == run.owner_id or _is_teammate(user, run.owner_id)


@require_safe
def run_detail(request: HttpRequest, run_id: str) -> JsonResponse:
    run, failure = _run_for_viewer(request, run_id)
    if failure is not None:
        return failure
    report = run.report
    owned = _can_view_full_run(run, request.user)
    if owned and run.owner_id and not request.user.is_staff:
        # Exception overlay: effective view without mutating the stored report.
        from scanner.exception_overlay import active_exceptions_for, apply_exceptions, summarize_effective

        # The author's exceptions apply, also when a teammate is reading.
        exceptions = active_exceptions_for(owner=run.owner)
        if exceptions:
            effective = apply_exceptions(
                report.get("checks") or [], exceptions=exceptions, owner=run.owner, target=run.target
            )
            effective_summary = summarize_effective(effective)
            report = dict(report)
            report["checks"] = effective
            summary = dict(report.get("summary") or {})
            summary["counts"] = effective_summary["counts"]
            summary["severity_counts"] = effective_summary["severity_counts"]
            summary["exceptions_applied"] = effective_summary["exceptions_applied"]
            report["summary"] = summary
    if not report.get("orchestration"):
        report = {**report, "orchestration": build_orchestration(report)}
    payload = report_for_viewer(
        report, request.user, owned=owned
    )
    from scanner.report_access import posture_for_report

    # Graded from the full result (with the author's accepted exceptions), the same for every viewer.
    payload["summary"] = {**(payload.get("summary") or {}), "posture": posture_for_report(report)}
    if owned and run.owner_id:
        from scanner.ledger_views import entry_public
        from scanner.models import LedgerEntry

        entry = LedgerEntry.objects.filter(run_id=str(run.id)).first()
        payload["ledger"] = (
            entry_public(entry, can_share=bool(request.user.is_authenticated and request.user.pk == run.owner_id))
            if entry
            else None
        )
    response = JsonResponse(payload)
    response["Cache-Control"] = "no-store"
    response["X-Robots-Tag"] = "noindex, nofollow"
    return response


@require_safe
def run_brief(request: HttpRequest, run_id: str) -> JsonResponse:
    run, failure = _run_for_viewer(request, run_id)
    if failure is not None:
        return failure
    if not has_full_report(request.user):
        return error("an active full-report subscription is required", 402)
    if not _can_view_full_run(run, request.user):
        return error("run not found", 404)
    response = JsonResponse(build_assessment_brief(run.report))
    response["Cache-Control"] = "no-store"
    response["X-Robots-Tag"] = "noindex, nofollow"
    return response


@require_safe
def run_pdf(request: HttpRequest, run_id: str) -> HttpResponse:
    if not request.user.is_authenticated:
        return error("sign in required", 401)
    if not has_report_export(request.user):
        return error("an active subscription is required to download PDF reports", 402)
    run, failure = _run_for_viewer(request, run_id)
    if failure is not None:
        return failure
    if not _can_view_full_run(run, request.user):
        return error("run not found", 404)
    from scanner.enterprise_views import _effective_report
    from scanner.ledger_views import entry_public
    from scanner.models import LedgerEntry
    from scanner.organizations import current_membership

    # The author's accepted exceptions apply, as on the report page.
    effective, _ = _effective_report(run, run.owner) if run.owner_id else (run.report, 0)
    payload = report_for_viewer(effective, request.user)
    entry = LedgerEntry.objects.filter(run_id=str(run.id)).first()
    ledger = entry_public(entry, can_share=False) if entry else None
    membership = current_membership(run.owner) if run.owner_id else None
    prepared_for = membership.organization.name if membership else ""
    response = HttpResponse(
        render_report_pdf(payload, ledger=ledger, prepared_for=prepared_for), content_type="application/pdf"
    )
    response["Content-Disposition"] = f'attachment; filename="vulncult-{run.id}.pdf"'
    response["Cache-Control"] = "no-store"
    response["X-Robots-Tag"] = "noindex, nofollow"
    return response


def _index_file() -> Path:
    return Path(settings.SPA_DIR) / "index.html"


def _inject_csp_nonce(content: str, nonce: str) -> str:
    """Inject CSP nonce into all script tags in HTML that need it."""
    # Inject nonce into theme-init.js script tag
    content = content.replace(
        '<script src="/static/spa/theme-init.js"></script>',
        f'<script src="/static/spa/theme-init.js" nonce="{nonce}"></script>'
    )
    # Inject nonce into module script tag (Vite entry point)
    content = content.replace(
        '<script type="module" src="/src/main.tsx"></script>',
        f'<script type="module" src="/src/main.tsx" nonce="{nonce}"></script>'
    )
    # Inject nonce into any built module script tag (Vite production build)
    content = content.replace(
        '<script type="module" crossorigin src="/static/spa/assets/',
        f'<script type="module" crossorigin nonce="{nonce}" src="/static/spa/assets/'
    )
    return content


@require_safe
def spa_index(request: HttpRequest, path: str = "") -> HttpResponse:
    if path.startswith(("api/", "static/")):
        raise Http404
    index = _index_file()
    if not index.is_file():
        return HttpResponse(
            "Frontend build not found. Run `npm install && npm run build` in frontend/.",
            status=503,
            content_type="text/plain; charset=utf-8",
        )
    content = index.read_text(encoding="utf-8")
    # Inject CSP nonce if available
    nonce = getattr(request, "csp_nonce", None)
    if nonce:
        content = _inject_csp_nonce(content, nonce)
    return HttpResponse(content, content_type="text/html; charset=utf-8")


@require_safe
def spa_asset(request: HttpRequest, asset: str) -> FileResponse:
    base = Path(settings.SPA_DIR).resolve()
    candidate = (base / asset).resolve()
    if candidate != base and base not in candidate.parents:
        raise Http404
    if not candidate.is_file():
        raise Http404
    content_type = mimetypes.guess_type(candidate.name)[0] or "application/octet-stream"
    return FileResponse(open(candidate, "rb"), content_type=content_type)


@require_safe
def favicon(request: HttpRequest) -> FileResponse:
    path = Path(settings.SPA_DIR) / "favicon.svg"
    if not path.is_file():
        raise Http404
    return FileResponse(open(path, "rb"), content_type="image/svg+xml")
