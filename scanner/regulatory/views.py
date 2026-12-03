"""Compliance programme API: programme, assets, verification, matrix, register.

Everything is scoped to the organization the signed-in user is currently
viewing. Owners and admins configure; members edit the register; viewers read.
"""
from __future__ import annotations

from datetime import date
from urllib.parse import urlsplit

from django.core.exceptions import ValidationError
from django.http import HttpRequest, JsonResponse
from django.views.decorators.http import require_http_methods

from scanner import domain_verification
from scanner.audit import log_audit
from scanner.entitlements import user_entitlements
from scanner.models import (
    Asset,
    AuditLog,
    ComplianceProgramme,
    OrganizationMembership,
    ProgrammeAsset,
    RegisterEntry,
    ScanSchedule,
)
from scanner.organizations import current_membership
from scanner.regulatory.catalogue import FRAMEWORKS, get_framework
from scanner.regulatory.coverage import active_programme, coverage_matrix
from scanner.regulatory.scheduling import ensure_schedule, remove_schedule
from scanner.views import _payload, error, require_same_origin

Role = OrganizationMembership.Role
MANAGERS = {Role.OWNER, Role.ADMIN}
EDITORS = MANAGERS | {Role.MEMBER}


def _context(request):
    """(membership, programme, failure)."""
    user = request.user
    if not getattr(user, "is_authenticated", False):
        return None, None, error("sign in required", 401)
    membership = current_membership(user, request)
    if membership is None:
        return None, None, error("Create or join an organization first.", 403)
    claimed = request.headers.get("X-VulnCult-Org", "").strip()
    if request.method not in ("GET", "HEAD") and claimed and claimed != str(membership.organization_id):
        return None, None, error(
            "You switched organization in another tab. Reload this page before making changes.", 409
        )
    return membership, active_programme(membership.organization), None


def _audit(request, programme, change: str, **meta):
    log_audit(
        AuditLog.Action.SETTING_CHANGED,
        resource_type=AuditLog.ResourceType.SETTING,
        resource_id=f"compliance-programme-{programme.pk}",
        actor=request.user,
        request=request,
        metadata={"change": change, "organization": programme.organization.name, **meta},
    )


def _body(request):
    try:
        return _payload(request), None
    except ValueError as exc:
        return None, error(str(exc), 400)


def _programme_public(programme: ComplianceProgramme | None) -> dict | None:
    if programme is None:
        return None
    return {
        "id": programme.pk,
        "framework": programme.framework,
        "catalogue_version": programme.catalogue_version,
        "tier": programme.tier,
        "institution_type": programme.institution_type,
        "quarter_start_month": programme.quarter_start_month,
        "provider_name": programme.provider_name,
        "provider_licence_no": programme.provider_licence_no,
        "ai_opt_in": programme.ai_opt_in,
        "updated_at": programme.updated_at.isoformat(),
    }


def _asset_public(link: ProgrammeAsset) -> dict:
    asset = link.asset
    schedule = link.schedule
    return {
        "id": link.pk,
        "asset_id": asset.pk,
        "hostname": asset.hostname,
        "target": asset.target,
        "verified_at": asset.verified_at.isoformat() if asset.verified_at else None,
        "verification_method": asset.verification_method,
        "verification_checked_at": asset.verification_checked_at.isoformat() if asset.verification_checked_at else None,
        "verification_error": asset.verification_error,
        "instructions": domain_verification.instructions(asset),
        "schedule": (
            {"id": schedule.pk, "status": schedule.status, "next_run_at": schedule.next_run_at.isoformat(), "last_error": schedule.last_error}
            if schedule
            else None
        ),
    }


@require_http_methods(["GET"])
def frameworks(request: HttpRequest) -> JsonResponse:
    if not getattr(request.user, "is_authenticated", False):
        return error("sign in required", 401)
    return JsonResponse({
        "frameworks": [
            {"id": fw.id, "name": fw.name, "version": fw.version, "source_url": fw.source_url,
             "tiers": {str(t): label for t, label in fw.tier_institutions.items()}}
            for fw in FRAMEWORKS.values()
        ]
    })


@require_http_methods(["GET", "POST", "PATCH"])
@require_same_origin
def programme_view(request: HttpRequest) -> JsonResponse:
    membership, programme, failure = _context(request)
    if failure:
        return failure
    if request.method == "GET":
        return JsonResponse({
            "programme": _programme_public(programme),
            "role": membership.role,
            "organization_id": membership.organization_id,
            "organization_name": membership.organization.name,
        })
    if membership.role not in MANAGERS:
        return error("Only owners and admins can change the compliance programme.", 403)
    payload, failure = _body(request)
    if failure:
        return failure
    if isinstance(payload.get("tier"), bool):
        return error("tier must be a number from 1 to 5.", 400)

    if request.method == "POST":
        if programme is not None:
            return error("This organization already has a compliance programme.", 409)
        if not user_entitlements(request.user)["full_report"]:
            return error("Regulator Autopilot is available on paid plans.", 402)
        framework_id = str(payload.get("framework") or "")
        if framework_id not in FRAMEWORKS:
            return error("This framework is not available.", 400)
        if ComplianceProgramme.objects.filter(organization=membership.organization).exists():
            return error(
                "This organization already has a compliance programme for a framework that is no longer available.", 409
            )
        programme = ComplianceProgramme(
            organization=membership.organization,
            framework=framework_id,
            catalogue_version=get_framework(framework_id).version,
            tier=payload.get("tier"),
            institution_type=str(payload.get("institution_type") or "").strip()[:64],
        )
        try:
            programme.full_clean()
        except (ValidationError, TypeError) as exc:
            return error(f"Invalid programme: {exc}", 400)
        programme.save()
        _audit(request, programme, "programme_created", tier=programme.tier)
        return JsonResponse({"programme": _programme_public(programme)}, status=201)

    # PATCH
    if programme is None:
        return error("No compliance programme yet.", 404)
    changes = {}
    for field in ("tier", "institution_type", "quarter_start_month", "provider_name", "provider_licence_no"):
        if field in payload:
            value = payload[field]
            setattr(programme, field, value.strip() if isinstance(value, str) else value)
            changes[field] = value
    try:
        programme.full_clean()
    except (ValidationError, TypeError) as exc:
        return error(f"Invalid programme: {exc}", 400)
    programme.save()
    _audit(request, programme, "programme_updated", fields=sorted(changes))
    return JsonResponse({"programme": _programme_public(programme)})


@require_http_methods(["GET"])
def matrix(request: HttpRequest) -> JsonResponse:
    _, programme, failure = _context(request)
    if failure:
        return failure
    if programme is None:
        return error("No compliance programme yet.", 404)
    return JsonResponse(coverage_matrix(programme))


@require_http_methods(["GET", "POST"])
@require_same_origin
def assets(request: HttpRequest) -> JsonResponse:
    membership, programme, failure = _context(request)
    if failure:
        return failure
    if programme is None:
        return error("No compliance programme yet.", 404)
    if request.method == "GET":
        links = programme.assets.select_related("asset", "schedule").order_by("asset__hostname")
        return JsonResponse({"assets": [_asset_public(link) for link in links]})
    if membership.role not in MANAGERS:
        return error("Only owners and admins can add assets.", 403)
    payload, failure = _body(request)
    if failure:
        return failure
    target = str(payload.get("target") or "").strip()
    if not target.startswith(("http://", "https://")):
        return error("Enter the site address, starting with https://", 400)
    hostname = (urlsplit(target).hostname or "").lower()
    if not hostname:
        return error("Enter a valid site address.", 400)
    asset, _ = Asset.objects.get_or_create(
        owner=request.user, hostname=hostname, defaults={"target": f"https://{hostname}", "label": hostname}
    )
    link, created = ProgrammeAsset.objects.get_or_create(programme=programme, asset=asset, defaults={"added_by": request.user})
    if created:
        _audit(request, programme, "asset_added", hostname=hostname)
    return JsonResponse({"asset": _asset_public(link)}, status=201 if created else 200)


def _link_or_404(programme, link_id):
    return programme.assets.select_related("asset", "schedule").filter(pk=link_id).first()


@require_http_methods(["POST"])
@require_same_origin
def asset_verify(request: HttpRequest, link_id: int) -> JsonResponse:
    membership, programme, failure = _context(request)
    if failure:
        return failure
    if programme is None or membership.role not in MANAGERS:
        return error("Only owners and admins can verify assets.", 403)
    link = _link_or_404(programme, link_id)
    if link is None:
        return error("asset not found", 404)
    result = domain_verification.verify(link.asset)
    if result.ok:
        ensure_schedule(link, actor=request.user)
    elif not result.transient and link.schedule_id:
        ScanSchedule.objects.filter(pk=link.schedule_id).update(
            status=ScanSchedule.Status.PAUSED, last_error=f"Domain verification failed: {result.detail}"[:1000]
        )
    _audit(request, programme, "asset_verification", hostname=link.asset.hostname, ok=result.ok, method=result.method)
    link.refresh_from_db()
    return JsonResponse({"result": {"ok": result.ok, "method": result.method, "detail": result.detail}, "asset": _asset_public(link)})


@require_http_methods(["DELETE"])
@require_same_origin
def asset_remove(request: HttpRequest, link_id: int) -> JsonResponse:
    membership, programme, failure = _context(request)
    if failure:
        return failure
    if programme is None or membership.role not in MANAGERS:
        return error("Only owners and admins can remove assets.", 403)
    link = _link_or_404(programme, link_id)
    if link is None:
        return error("asset not found", 404)
    hostname = link.asset.hostname
    remove_schedule(link)
    link.delete()
    _audit(request, programme, "asset_removed", hostname=hostname)
    return JsonResponse({"ok": True})


@require_http_methods(["PATCH"])
@require_same_origin
def register_entry(request: HttpRequest, ref: str) -> JsonResponse:
    membership, programme, failure = _context(request)
    if failure:
        return failure
    if programme is None:
        return error("No compliance programme yet.", 404)
    if membership.role not in EDITORS:
        return error("Viewers can't edit the register.", 403)
    try:
        get_framework(programme.framework).by_ref(ref)
    except KeyError:
        return error("Unknown section.", 400)
    payload, failure = _body(request)
    if failure:
        return failure
    entry = RegisterEntry.objects.filter(programme=programme, ref=ref).first() or RegisterEntry(programme=programme, ref=ref)
    if "status" in payload:
        if payload["status"] not in RegisterEntry.Status.values:
            return error("Unknown status.", 400)
        entry.status = payload["status"]
    if "owner_id" in payload:
        owner_id = payload["owner_id"]
        if owner_id in (None, ""):
            entry.owner = None
        else:
            try:
                owner_id = int(owner_id)
            except (TypeError, ValueError):
                return error("owner_id must be a member's id.", 400)
            member = OrganizationMembership.objects.filter(
                organization=programme.organization, user_id=owner_id, status=OrganizationMembership.Status.ACTIVE
            ).select_related("user").first()
            if member is None:
                return error("The owner must be a member of this organization.", 400)
            entry.owner = member.user
    for field in ("notes", "approved_by", "approval_ref"):
        if field in payload:
            setattr(entry, field, str(payload[field] or "").strip())
    for field in ("last_reviewed_on", "approved_on"):
        if field in payload:
            raw = payload[field]
            try:
                setattr(entry, field, date.fromisoformat(raw) if raw else None)
            except (TypeError, ValueError):
                return error(f"{field} must be a date (YYYY-MM-DD).", 400)
    entry.updated_by = request.user
    try:
        entry.full_clean()
    except ValidationError as exc:
        return error(f"Invalid entry: {exc}", 400)
    entry.save()
    _audit(request, programme, "register_updated", ref=ref, status=entry.status)
    return JsonResponse({"entry": {"ref": entry.ref, "status": entry.status}})
