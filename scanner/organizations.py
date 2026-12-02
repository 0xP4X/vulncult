"""Organizations: one team, one shared plan, shared reports.

How it works
------------
* Every organization has exactly one owner. A user can own one organization;
  it is also where their subscription is billed.
* Members of an organization share its plan: if the organization has an active
  subscription, every active member gets those entitlements.
* Members can open each other's reports (read only). Only the author can change
  a report's exceptions.
* People join by invitation. An invitation is addressed to an email; joining
  needs the invitee to accept while signed in with that verified address, so
  nobody is added to a team without agreeing to it.
* Roles: owner (everything, incl. billing, transfer and delete), admin (team and
  settings; can manage members and viewers), member (run assessments),
  viewer (read only).
"""
from __future__ import annotations

from datetime import timedelta

from django.conf import settings
from django.core.exceptions import ValidationError
from django.core.mail import send_mail
from django.core.validators import validate_email
from django.db import IntegrityError, transaction
from django.http import HttpRequest, JsonResponse
from django.utils import timezone
from django.utils.text import slugify
from django.views.decorators.http import require_http_methods

from scanner.audit import log_audit
from scanner.models import (
    AuditLog,
    BillingRecord,
    Organization,
    OrganizationInvitation,
    OrganizationMembership,
    Run,
    Subscription,
)
from scanner.views import _payload, error, require_same_origin

Role = OrganizationMembership.Role
Status = OrganizationMembership.Status

SESSION_KEY = "vc_active_org"
MAX_MEMBERS = 100
MAX_OPEN_INVITATIONS = 50
BILLING_STATUSES = (Subscription.Status.ACTIVE, Subscription.Status.TRIALING, Subscription.Status.PAST_DUE)
ROLE_RANK = {Role.VIEWER: 0, Role.MEMBER: 1, Role.ADMIN: 2, Role.OWNER: 3}


# ---------------------------------------------------------------------------
# Helpers used across the app
# ---------------------------------------------------------------------------

def unique_org_slug(name: str, *, exclude_pk=None) -> str:
    base = slugify(name)[:48].strip("-") or "team"
    slug = base
    n = 2
    qs = Organization.objects.all()
    if exclude_pk is not None:
        qs = qs.exclude(pk=exclude_pk)
    while qs.filter(slug=slug).exists():
        slug = f"{base}-{n}"
        n += 1
    return slug


def default_org_name(user) -> str:
    profile = getattr(user, "vulncult_profile", None)
    company = (getattr(profile, "company", "") or "").strip()
    if company:
        return company[:200]
    first = (user.first_name or "").strip()
    if first:
        return f"{first}'s team"[:200]
    local = (user.email or user.username or "My").split("@")[0]
    return f"{local}'s team"[:200]


def owned_organization(user):
    return (
        Organization.objects.filter(owner=user, status=Organization.Status.ACTIVE)
        .order_by("created_at")
        .first()
    )


def ensure_owned_organization(user) -> Organization:
    """The organization a user's own subscription is billed to (created if missing)."""
    org = owned_organization(user)
    if org is None:
        name = default_org_name(user)
        org = Organization.objects.create(
            name=name,
            slug=unique_org_slug(name),
            owner=user,
            billing_email=user.email or "",
            status=Organization.Status.ACTIVE,
        )
    OrganizationMembership.objects.update_or_create(
        organization=org,
        user=user,
        defaults={"role": Role.OWNER, "status": Status.ACTIVE},
    )
    OrganizationMembership.objects.filter(organization=org, user=user, joined_at__isnull=True).update(
        joined_at=timezone.now()
    )
    return org


def active_memberships(user):
    if not getattr(user, "is_authenticated", False):
        return OrganizationMembership.objects.none()
    return (
        OrganizationMembership.objects.filter(
            user=user, status=Status.ACTIVE, organization__status=Organization.Status.ACTIVE
        )
        .select_related("organization", "organization__owner")
    )


def current_membership(user, request: HttpRequest | None = None):
    """The organization the user is looking at: chosen one, else owned, else newest joined."""
    memberships = list(active_memberships(user))
    if not memberships:
        return None
    if request is not None:
        chosen = request.session.get(SESSION_KEY)
        for m in memberships:
            if str(m.organization_id) == str(chosen):
                return m
    owned = [m for m in memberships if m.role == Role.OWNER]
    if owned:
        return sorted(owned, key=lambda m: m.organization.created_at)[0]
    return sorted(memberships, key=lambda m: m.joined_at or m.created_at, reverse=True)[0]


def teammate_ids(user) -> set[int]:
    """Users who share at least one active organization with ``user`` (excluding them)."""
    if not getattr(user, "is_authenticated", False):
        return set()
    org_ids = active_memberships(user).values_list("organization_id", flat=True)
    return set(
        OrganizationMembership.objects.filter(organization_id__in=list(org_ids), status=Status.ACTIVE)
        .exclude(user=user)
        .values_list("user_id", flat=True)
    )


def is_teammate(user, other_id) -> bool:
    return bool(other_id) and other_id in teammate_ids(user)


def _name(user) -> str:
    if user is None:
        return ""
    return user.get_full_name() or user.email or user.username


def org_subscription(org):
    return (
        Subscription.objects.filter(organization=org, status__in=BILLING_STATUSES)
        .select_related("plan")
        .order_by("-created_at")
        .first()
    )


def org_public(org: Organization, membership: OrganizationMembership | None) -> dict:
    role = membership.role if membership else None
    manager = role in (Role.OWNER, Role.ADMIN)
    sub = org_subscription(org)
    return {
        "id": str(org.id),
        "name": org.name,
        "slug": org.slug,
        "description": org.description,
        "status": org.status,
        # Billing contact is only shown to people who manage the organization.
        "billingEmail": org.billing_email if manager else "",
        "ownerId": str(org.owner_id),
        "ownerName": _name(org.owner),
        "createdAt": org.created_at.isoformat(),
        "updatedAt": org.updated_at.isoformat(),
        "role": role,
        "memberCount": org.memberships.filter(status=Status.ACTIVE).count(),
        "plan": (
            {"name": sub.plan.name, "slug": sub.plan.slug, "status": sub.status}
            if sub is not None
            else {"name": "Free", "slug": "free", "status": ""}
        ),
    }


def member_public(m: OrganizationMembership) -> dict:
    return {
        "id": str(m.id),
        "organizationId": str(m.organization_id),
        "userId": str(m.user_id),
        "user": {"id": str(m.user_id), "name": _name(m.user), "email": m.user.email},
        "role": m.role,
        "status": m.status,
        "invitedBy": _name(m.invited_by) if m.invited_by_id else None,
        "joinedAt": m.joined_at.isoformat() if m.joined_at else None,
        "createdAt": m.created_at.isoformat(),
        "updatedAt": m.updated_at.isoformat(),
    }


def invitation_public(inv: OrganizationInvitation) -> dict:
    return {
        "id": str(inv.id),
        "email": inv.email,
        "role": inv.role,
        "invitedBy": _name(inv.invited_by) if inv.invited_by_id else None,
        "sentAt": inv.sent_at.isoformat(),
        "expiresAt": inv.expires_at.isoformat(),
        "organization": {"id": str(inv.organization_id), "name": inv.organization.name},
    }


def open_invitations_for(user):
    if not getattr(user, "is_authenticated", False) or not user.email:
        return OrganizationInvitation.objects.none()
    member_orgs = OrganizationMembership.objects.filter(user=user, status=Status.ACTIVE).values_list(
        "organization_id", flat=True
    )
    return (
        OrganizationInvitation.open()
        .filter(email__iexact=user.email, organization__status=Organization.Status.ACTIVE)
        .exclude(organization_id__in=list(member_orgs))
        .select_related("organization", "invited_by")
    )


def organization_context(user, request: HttpRequest | None = None) -> dict:
    """Organization fields for the account payload."""
    memberships = list(active_memberships(user))
    current = current_membership(user, request)
    data = {
        "organization": None,
        "memberships": [],
        "membershipRole": None,
        "organizations": [
            {"id": str(m.organization_id), "name": m.organization.name, "role": m.role}
            for m in sorted(memberships, key=lambda m: m.organization.name.lower())
        ],
        "invitations": [invitation_public(i) for i in open_invitations_for(user)],
        "pendingInvitations": [],
        "teamReports": [],
        "canCreateOrganization": owned_organization(user) is None,
    }
    if current is None:
        return data
    org = current.organization
    data["organization"] = org_public(org, current)
    data["membershipRole"] = current.role
    data["memberships"] = [
        member_public(m)
        for m in org.memberships.filter(status=Status.ACTIVE)
        .select_related("user", "invited_by")
        .order_by("created_at")
    ]
    if current.role in (Role.OWNER, Role.ADMIN):
        data["pendingInvitations"] = [
            invitation_public(i)
            for i in OrganizationInvitation.open().filter(organization=org).select_related("organization", "invited_by")
        ]
    mates = [m["userId"] for m in data["memberships"] if m["userId"] != str(user.pk)]
    if mates:
        data["teamReports"] = [
            {**run.to_summary(), "author": _name(run.owner)}
            for run in Run.objects.filter(owner_id__in=mates).select_related("owner").order_by("-created_at")[:20]
        ]
    return data


def _send_invitation_email(inv: OrganizationInvitation) -> None:
    inviter = _name(inv.invited_by) or "A teammate"
    link = f"{settings.SITE_URL}/account/organization"
    send_mail(
        f"{inviter} invited you to {inv.organization.name} on VulnCult",
        (
            f"{inviter} invited you to join {inv.organization.name} on VulnCult as {inv.get_role_display().lower()}.\n\n"
            f"Sign in or create an account with this email address ({inv.email}), then accept the "
            f"invitation here:\n\n{link}\n\n"
            f"The invitation expires on {inv.expires_at:%d %B %Y}. If you were not expecting it, you can ignore this email."
        ),
        settings.DEFAULT_FROM_EMAIL,
        [inv.email],
        fail_silently=True,
    )


# ---------------------------------------------------------------------------
# Permission rules
# ---------------------------------------------------------------------------

def _can_manage(actor_role) -> bool:
    return actor_role in (Role.OWNER, Role.ADMIN)


def _can_grant(actor_role, role) -> bool:
    """Owners can grant admin, member or viewer; admins only member or viewer."""
    if role == Role.OWNER or role not in Role.values:
        return False
    if actor_role == Role.OWNER:
        return True
    if actor_role == Role.ADMIN:
        return role in (Role.MEMBER, Role.VIEWER)
    return False


def _can_act_on(actor_role, target_role) -> bool:
    """Owners manage everyone but themselves; admins manage members and viewers."""
    if target_role == Role.OWNER:
        return False
    if actor_role == Role.OWNER:
        return True
    return actor_role == Role.ADMIN and target_role in (Role.MEMBER, Role.VIEWER)


def _audit(request, action, org, **meta):
    log_audit(
        action,
        resource_type=AuditLog.ResourceType.ORGANIZATION,
        resource_id=str(org.pk),
        actor=request.user,
        request=request,
        metadata={"organization": org.name, **meta},
    )


def _signed_in(request):
    user = request.user
    return user if getattr(user, "is_authenticated", False) else None


def _membership_or_404(user, org_id):
    return (
        OrganizationMembership.objects.filter(
            user=user, organization_id=org_id, status=Status.ACTIVE, organization__status=Organization.Status.ACTIVE
        )
        .select_related("organization")
        .first()
    )


def _json(request):
    try:
        return _payload(request), None
    except ValueError as exc:
        return None, error(str(exc), 400)


# ---------------------------------------------------------------------------
# Views
# ---------------------------------------------------------------------------

@require_http_methods(["GET", "POST"])
@require_same_origin
def organizations(request: HttpRequest) -> JsonResponse:
    user = _signed_in(request)
    if user is None:
        return error("sign in required", 401)
    if request.method == "GET":
        return JsonResponse({
            "organizations": [org_public(m.organization, m) for m in active_memberships(user)],
            "invitations": [invitation_public(i) for i in open_invitations_for(user)],
        })

    payload, failure = _json(request)
    if failure:
        return failure
    existing = owned_organization(user)
    if existing is not None:
        return error(f"You already own {existing.name}. Rename it instead of creating another.", 409)
    name = str(payload.get("name") or "").strip()[:200]
    description = str(payload.get("description") or "").strip()[:500]
    billing_email = str(payload.get("billingEmail") or "").strip()[:254] or (user.email or "")
    if len(name) < 2:
        return error("Enter an organization name of at least 2 characters.", 400)
    try:
        validate_email(billing_email)
    except ValidationError:
        return error("Enter a valid billing email.", 400)
    with transaction.atomic():
        org = Organization.objects.create(
            name=name,
            slug=unique_org_slug(name),
            description=description,
            billing_email=billing_email,
            owner=user,
        )
        membership = OrganizationMembership.objects.create(
            organization=org, user=user, role=Role.OWNER, status=Status.ACTIVE, joined_at=timezone.now()
        )
    request.session[SESSION_KEY] = str(org.id)
    _audit(request, AuditLog.Action.ORG_UPDATED, org, change="created")
    return JsonResponse({"organization": org_public(org, membership)}, status=201)


@require_http_methods(["GET", "PATCH", "DELETE"])
@require_same_origin
def organization(request: HttpRequest, org_id: int) -> JsonResponse:
    user = _signed_in(request)
    if user is None:
        return error("sign in required", 401)
    membership = _membership_or_404(user, org_id)
    if membership is None:
        return error("organization not found", 404)
    org = membership.organization

    if request.method == "GET":
        return JsonResponse({"organization": org_public(org, membership)})

    if request.method == "PATCH":
        if not _can_manage(membership.role):
            return error("Only owners and admins can change the organization.", 403)
        payload, failure = _json(request)
        if failure:
            return failure
        changed = {}
        if "name" in payload:
            name = str(payload.get("name") or "").strip()[:200]
            if len(name) < 2:
                return error("Enter an organization name of at least 2 characters.", 400)
            if name != org.name:
                changed["name"] = [org.name, name]
                org.name = name
        if "description" in payload:
            org.description = str(payload.get("description") or "").strip()[:500]
        if "billingEmail" in payload:
            if membership.role != Role.OWNER:
                return error("Only the owner can change the billing email.", 403)
            billing_email = str(payload.get("billingEmail") or "").strip()[:254]
            try:
                validate_email(billing_email)
            except ValidationError:
                return error("Enter a valid billing email.", 400)
            if billing_email != org.billing_email:
                changed["billingEmail"] = True
                org.billing_email = billing_email
        org.save()
        if changed:
            _audit(request, AuditLog.Action.ORG_UPDATED, org, changes=changed)
        return JsonResponse({"organization": org_public(org, membership)})

    # DELETE
    if membership.role != Role.OWNER:
        return error("Only the owner can delete the organization.", 403)
    if Subscription.objects.filter(organization=org, status__in=BILLING_STATUSES).exists():
        return error("Cancel the subscription before deleting the organization.", 409)
    if BillingRecord.objects.filter(subscription__organization=org).exists():
        return error(
            "This organization has invoices on record, so it can't be deleted. Remove members or contact support.",
            409,
        )
    _audit(request, AuditLog.Action.ORG_DELETED, org, members=org.memberships.count())
    org.delete()
    request.session.pop(SESSION_KEY, None)
    return JsonResponse({"ok": True})


@require_http_methods(["POST"])
@require_same_origin
def organization_switch(request: HttpRequest, org_id: int) -> JsonResponse:
    user = _signed_in(request)
    if user is None:
        return error("sign in required", 401)
    if _membership_or_404(user, org_id) is None:
        return error("organization not found", 404)
    request.session[SESSION_KEY] = str(org_id)
    return JsonResponse({"ok": True})


@require_http_methods(["POST"])
@require_same_origin
def organization_leave(request: HttpRequest, org_id: int) -> JsonResponse:
    user = _signed_in(request)
    if user is None:
        return error("sign in required", 401)
    membership = _membership_or_404(user, org_id)
    if membership is None:
        return error("organization not found", 404)
    if membership.role == Role.OWNER:
        return error("Owners can't leave. Transfer ownership first, or delete the organization.", 400)
    org = membership.organization
    membership.delete()
    if str(request.session.get(SESSION_KEY)) == str(org_id):
        request.session.pop(SESSION_KEY, None)
    _audit(request, AuditLog.Action.TEAM_LEFT, org, email=user.email)
    return JsonResponse({"ok": True})


@require_http_methods(["POST"])
@require_same_origin
def organization_transfer(request: HttpRequest, org_id: int) -> JsonResponse:
    user = _signed_in(request)
    if user is None:
        return error("sign in required", 401)
    membership = _membership_or_404(user, org_id)
    if membership is None:
        return error("organization not found", 404)
    if membership.role != Role.OWNER:
        return error("Only the owner can transfer ownership.", 403)
    payload, failure = _json(request)
    if failure:
        return failure
    raw_id = str(payload.get("memberId") or "").strip()
    target = (
        OrganizationMembership.objects.filter(organization_id=org_id, id=int(raw_id), status=Status.ACTIVE)
        .select_related("user")
        .first()
        if raw_id.isdigit()
        else None
    )
    if target is None or target.user_id == user.pk:
        return error("Choose an active member to make owner.", 400)
    if owned_organization(target.user) is not None:
        return error(f"{_name(target.user)} already owns an organization, so they can't take this one.", 409)
    org = membership.organization
    with transaction.atomic():
        target.role = Role.OWNER
        target.save(update_fields=["role", "updated_at"])
        membership.role = Role.ADMIN
        membership.save(update_fields=["role", "updated_at"])
        org.owner = target.user
        org.save(update_fields=["owner", "updated_at"])
    _audit(request, AuditLog.Action.ORG_TRANSFERRED, org, to=target.user.email)
    return JsonResponse({"organization": org_public(org, membership)})


@require_http_methods(["GET", "POST"])
@require_same_origin
def organization_members(request: HttpRequest, org_id: int) -> JsonResponse:
    user = _signed_in(request)
    if user is None:
        return error("sign in required", 401)
    membership = _membership_or_404(user, org_id)
    if membership is None:
        return error("organization not found", 404)
    org = membership.organization

    if request.method == "GET":
        members = org.memberships.filter(status=Status.ACTIVE).select_related("user", "invited_by").order_by("created_at")
        invitations = (
            OrganizationInvitation.open().filter(organization=org).select_related("organization", "invited_by")
            if _can_manage(membership.role)
            else []
        )
        return JsonResponse({
            "members": [member_public(m) for m in members],
            "invitations": [invitation_public(i) for i in invitations],
        })

    # POST: invite by email
    if not _can_manage(membership.role):
        return error("Only owners and admins can invite people.", 403)
    payload, failure = _json(request)
    if failure:
        return failure
    email = str(payload.get("email") or "").strip().lower()[:254]
    role = str(payload.get("role") or Role.MEMBER).strip()
    try:
        validate_email(email)
    except ValidationError:
        return error("Enter a valid email address.", 400)
    if role == Role.OWNER:
        return error("Invite them as an admin, then transfer ownership once they've joined.", 400)
    if not _can_grant(membership.role, role):
        return error("Admins can invite members and viewers only.", 403)
    if org.memberships.filter(user__email__iexact=email, status=Status.ACTIVE).exists():
        return error(f"{email} is already in {org.name}.", 409)
    if org.memberships.filter(status=Status.ACTIVE).count() >= MAX_MEMBERS:
        return error(f"Organizations can have up to {MAX_MEMBERS} members.", 409)

    now = timezone.now()
    expires = now + timedelta(days=OrganizationInvitation.EXPIRY_DAYS)
    inv = OrganizationInvitation.open().filter(organization=org, email__iexact=email).first()
    created = inv is None
    if created:
        if OrganizationInvitation.open().filter(organization=org).count() >= MAX_OPEN_INVITATIONS:
            return error("Too many open invitations. Revoke some before sending more.", 429)
        inv = OrganizationInvitation.objects.create(
            organization=org, email=email, role=role, invited_by=user, sent_at=now, expires_at=expires
        )
    else:
        inv.role = role
        inv.invited_by = user
        inv.sent_at = now
        inv.expires_at = expires
        inv.save(update_fields=["role", "invited_by", "sent_at", "expires_at"])
    _send_invitation_email(inv)
    _audit(request, AuditLog.Action.TEAM_INVITED, org, email=email, role=role, resent=not created)
    return JsonResponse({"invitation": invitation_public(inv), "resent": not created}, status=201 if created else 200)


@require_http_methods(["PATCH", "DELETE"])
@require_same_origin
def organization_member(request: HttpRequest, org_id: int, member_id: int) -> JsonResponse:
    user = _signed_in(request)
    if user is None:
        return error("sign in required", 401)
    membership = _membership_or_404(user, org_id)
    if membership is None:
        return error("organization not found", 404)
    if not _can_manage(membership.role):
        return error("Only owners and admins can manage members.", 403)
    target = (
        OrganizationMembership.objects.filter(id=member_id, organization_id=org_id, status=Status.ACTIVE)
        .select_related("user")
        .first()
    )
    if target is None:
        return error("member not found", 404)
    if target.user_id == user.pk:
        return error("You can't change your own role here.", 400)
    if not _can_act_on(membership.role, target.role):
        return error(
            "The owner can only be changed by transferring ownership."
            if target.role == Role.OWNER
            else "Admins can manage members and viewers only.",
            403,
        )
    org = membership.organization

    if request.method == "DELETE":
        email = target.user.email
        target.delete()
        _audit(request, AuditLog.Action.TEAM_REMOVED, org, email=email)
        return JsonResponse({"ok": True})

    payload, failure = _json(request)
    if failure:
        return failure
    role = str(payload.get("role") or "").strip()
    if role == Role.OWNER:
        return error("Use 'Make owner' to transfer ownership.", 400)
    if not _can_grant(membership.role, role):
        return error("Admins can set the member and viewer roles only.", 403)
    previous = target.role
    target.role = role
    target.save(update_fields=["role", "updated_at"])
    _audit(request, AuditLog.Action.TEAM_ROLE_CHANGED, org, email=target.user.email, previous=previous, role=role)
    return JsonResponse({"membership": member_public(target)})


@require_http_methods(["POST", "DELETE"])
@require_same_origin
def organization_invitation(request: HttpRequest, org_id: int, invitation_id: int) -> JsonResponse:
    """Managers resend (POST) or revoke (DELETE) an open invitation."""
    user = _signed_in(request)
    if user is None:
        return error("sign in required", 401)
    membership = _membership_or_404(user, org_id)
    if membership is None:
        return error("organization not found", 404)
    if not _can_manage(membership.role):
        return error("Only owners and admins can manage invitations.", 403)
    inv = OrganizationInvitation.open().filter(id=invitation_id, organization_id=org_id).select_related("organization").first()
    if inv is None:
        return error("invitation not found", 404)
    if not _can_grant(membership.role, inv.role):
        return error("Admins can manage invitations for members and viewers only.", 403)
    if request.method == "DELETE":
        inv.revoked_at = timezone.now()
        inv.save(update_fields=["revoked_at"])
        return JsonResponse({"ok": True})
    inv.sent_at = timezone.now()
    inv.expires_at = inv.sent_at + timedelta(days=OrganizationInvitation.EXPIRY_DAYS)
    inv.save(update_fields=["sent_at", "expires_at"])
    _send_invitation_email(inv)
    return JsonResponse({"invitation": invitation_public(inv)})


@require_http_methods(["POST"])
@require_same_origin
def invitation_respond(request: HttpRequest, invitation_id: int, decision: str) -> JsonResponse:
    """The invitee accepts or declines an invitation addressed to their email."""
    user = _signed_in(request)
    if user is None:
        return error("sign in required", 401)
    inv = open_invitations_for(user).filter(id=invitation_id).first()
    if inv is None:
        return error("This invitation is no longer valid.", 404)
    if decision == "decline":
        inv.declined_at = timezone.now()
        inv.save(update_fields=["declined_at"])
        return JsonResponse({"ok": True})
    profile = getattr(user, "vulncult_profile", None)
    if not user.is_staff and not (profile and profile.email_verified_at):
        return JsonResponse(
            {"error": "Verify your email address before joining a team.", "code": "email_unverified"}, status=403
        )
    org = inv.organization
    try:
        with transaction.atomic():
            membership, _ = OrganizationMembership.objects.update_or_create(
                organization=org,
                user=user,
                defaults={
                    "role": inv.role,
                    "status": Status.ACTIVE,
                    "invited_by": inv.invited_by,
                    "joined_at": timezone.now(),
                },
            )
            inv.accepted_at = timezone.now()
            inv.save(update_fields=["accepted_at"])
    except IntegrityError:
        return error("Could not join the organization. Try again.", 409)
    request.session[SESSION_KEY] = str(org.id)
    _audit(request, AuditLog.Action.TEAM_JOINED, org, email=user.email, role=inv.role)
    return JsonResponse({"organization": org_public(org, membership)})
