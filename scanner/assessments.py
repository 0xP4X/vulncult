from __future__ import annotations

from django.conf import settings
from django.http import HttpRequest, JsonResponse
from django.utils import timezone
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_POST, require_safe

from scanner.entitlements import user_entitlements
from scanner.jobs import start_assessment
from scanner.models import AssessmentJob
from scanner.services import assessment_limiter
from scanner.views import _attestation_reference, _payload, error, require_same_origin
from verifier import MODULE_CATALOG, PROFILES, validate_path


def _current_user(request: HttpRequest):
    if not request.user.is_authenticated or request.user.is_staff:
        return None
    return request.user


@require_POST
@require_same_origin
def create_assessment(request: HttpRequest) -> JsonResponse:
    user = _current_user(request)
    if user is None:
        return error("sign in required", 401)
    if not user_entitlements(user)["full_report"]:
        return JsonResponse(
            {
                "error": "an active subscription is required for background assessments",
                "code": "subscription_required",
                "upgrade_url": "/pricing#plans",
            },
            status=403,
        )
    if not assessment_limiter.allow(str(user.pk)):
        return error("too many assessment requests; wait before trying again", 429)
    try:
        payload = _payload(request)
    except ValueError as exc:
        return error(str(exc), 400)
    target = str(payload.get("target") or "").strip()
    if not target:
        return error("target URL is required", 400)
    if len(target) > 2048:
        return error("target URL is too long", 400)
    if payload.get("authorized") is not True:
        return error("authorization attestation is required", 400)
    profile = str(payload.get("profile") or "full").strip().lower()
    if profile not in PROFILES:
        return error("invalid profile", 400)
    try:
        path = validate_path(str(payload.get("path") or "/"))
        probe_path = validate_path(str(payload.get("probe_path") or path))
    except ValueError as exc:
        return error(str(exc), 400)
    known_modules = {str(module["id"]) for module in MODULE_CATALOG}
    raw_modules = payload.get("modules")
    modules: list[str] = []
    if raw_modules is not None:
        if not isinstance(raw_modules, list) or not raw_modules:
            return error("modules must be a non-empty list", 400)
        modules = [str(item).strip().lower() for item in raw_modules if str(item).strip()]
        if not modules:
            return error("modules must be a non-empty list", 400)
        unknown = sorted(set(modules) - known_modules)
        if unknown:
            return error(f"unknown module(s): {', '.join(unknown)}", 400)
    active = AssessmentJob.objects.filter(
        owner=user,
        status__in=[AssessmentJob.Status.QUEUED, AssessmentJob.Status.RUNNING],
    ).count()
    if active >= max(1, settings.ASSESSMENT_MAX_ACTIVE):
        return JsonResponse(
            {
                "error": (
                    f"you can have up to {settings.ASSESSMENT_MAX_ACTIVE} assessments "
                    "queued or running at once"
                ),
                "code": "assessment_limit",
            },
            status=409,
        )
    authorization_reference = str(payload.get("authorization_reference") or "").strip()[:200]
    if not authorization_reference:
        authorization_reference = _attestation_reference(user, target)
    job = AssessmentJob.objects.create(
        owner=user,
        target=target,
        profile=profile,
        modules=modules,
        payload={
            "path": path,
            "probe_path": probe_path,
            "authorized": True,
            "scope": settings.VERIFIER_SCOPE,
            "authorization_reference": authorization_reference,
            "authorization_contact": str(payload.get("authorization_contact") or "")[:200],
        },
    )
    start_assessment(str(job.id))
    return JsonResponse(job.to_public(), status=202)


@require_safe
def assessment_job(request: HttpRequest, job_id) -> JsonResponse:
    user = _current_user(request)
    if user is None:
        return error("sign in required", 401)
    job = AssessmentJob.objects.filter(pk=job_id, owner=user).first()
    if job is None:
        return error("assessment job not found", 404)
    return JsonResponse(job.to_public())


@csrf_exempt
@require_POST
@require_same_origin
def cancel_assessment(request: HttpRequest, job_id) -> JsonResponse:
    """Cancel a running or queued assessment job."""
    user = _current_user(request)
    if user is None:
        return error("sign in required", 401)
    job = AssessmentJob.objects.filter(pk=job_id, owner=user).first()
    if job is None:
        return error("assessment job not found", 404)
    if job.status not in (AssessmentJob.Status.QUEUED, AssessmentJob.Status.RUNNING):
        return error(f"cannot cancel assessment with status '{job.status}'", 409)
    job.status = AssessmentJob.Status.FAILED
    job.stage = "Cancelled"
    job.error = "Cancelled by user"
    job.finished_at = timezone.now()
    job.save(update_fields=["status", "stage", "error", "finished_at"])
    return JsonResponse(job.to_public())
