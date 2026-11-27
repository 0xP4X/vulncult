from __future__ import annotations

from datetime import timedelta
from urllib.parse import quote
import re
import secrets
import threading

from django.conf import settings
from django.contrib.auth import (
    authenticate,
    get_user_model,
    login,
    logout,
    update_session_auth_hash,
)
from django.contrib.auth.password_validation import validate_password
from django.contrib.auth.tokens import default_token_generator
from django.core.exceptions import ValidationError
from django.core import signing
from django.core.mail import send_mail
from django.core.validators import validate_email
from django.db import transaction
from django.db.models import Q
from django.http import HttpRequest, JsonResponse
from django.utils import timezone
from django.utils.encoding import force_bytes
from django.utils.http import urlsafe_base64_decode, urlsafe_base64_encode
from django.views.decorators.csrf import ensure_csrf_cookie
from django.views.decorators.http import require_POST, require_safe

from scanner.account_insights import build_account_analytics
from scanner.models import OrganizationMembership
from scanner.entitlements import (
    subscription_blocking_checkout,
    subscription_public,
    user_entitlements,
)
from scanner.models import (
    Organization,
    ApiKey,
    BillingRecord,
    ConsentRecord,
    CustomerProfile,
    OrganizationMembership,
    Plan,
    Run,
    Subscription,
    WebhookDelivery,
    WebhookSubscription,
)
from scanner.payments import (
    cancel_paystack_subscription,
    enable_paystack_subscription,
    paystack_manage_link,
)
from scanner.services import auth_limiter, key_limiter, login_limiter
from scanner.views import _payload, client_address, error, require_same_origin

User = get_user_model()


_EMAIL_VERIFICATION_SALT = "vulncult.email-verification"


def _user_public(user) -> dict:
    name = (user.first_name or "").strip() or (user.email or user.username).split("@")[0]
    profile = CustomerProfile.objects.filter(user=user).first()
    return {
        "id": str(user.pk),
        "email": user.email or user.username,
        "name": name,
        "is_staff": bool(user.is_staff),
        "email_verified": bool(profile and profile.email_verified_at),
        "joined_at": user.date_joined.isoformat(),
    }


def _profile_public(user) -> dict:
    profile = CustomerProfile.objects.filter(user=user).first()
    if profile is None:
        return {
            "company": "",
            "terms_version": "",
            "marketing_opt_in": False,
            "email_verified": False,
        }
    return {
        "company": profile.company,
        "terms_version": profile.terms_version,
        "marketing_opt_in": profile.marketing_opt_in,
        "email_verified": bool(profile.email_verified_at),
    }


def _email_verification_token(user) -> str:
    return signing.dumps(
        {"uid": user.pk, "email": user.email or user.username},
        salt=_EMAIL_VERIFICATION_SALT,
        compress=True,
    )


def send_verification_email(user) -> None:
    if not user.email or user.is_staff:
        return
    token = _email_verification_token(user)
    verify_url = f"{settings.SITE_URL}/verify-email?token={quote(token, safe='')}"
    hours = max(1, round(settings.EMAIL_VERIFICATION_TIMEOUT / 3600))
    send_mail(
        "Verify your VulnCult email",
        (
            "Confirm your email address to secure your VulnCult account. "
            f"The link expires after {hours} hours.\n\n"
            f"{verify_url}\n\n"
            "If you did not create this account, you can ignore this message."
        ),
        settings.DEFAULT_FROM_EMAIL,
        [user.email],
        fail_silently=True,
    )


def _checkout_public(user) -> dict:
    plan = Plan.objects.filter(slug="business", is_active=True).first()
    subscription = subscription_blocking_checkout(user)
    configured = bool(
        plan is not None
        and settings.PAYSTACK_ENABLED
        and settings.PAYSTACK_SECRET_KEY
        and plan.paystack_plan_code
        and plan.monthly_price > 0
    )
    if subscription is not None:
        reason = (
            "past_due"
            if subscription.status == Subscription.Status.PAST_DUE
            else "already_subscribed"
        )
    elif plan is None:
        reason = "plan_unavailable"
    elif not configured:
        reason = "payments_not_configured"
    else:
        reason = ""
    return {
        "plan": plan.slug if plan is not None else "business",
        "plan_name": plan.name if plan is not None else "Business",
        "price": plan.price_label if plan is not None else "",
        "currency": plan.currency if plan is not None else "",
        "available": configured and subscription is None,
        "reason": reason,
    }


def _account_payload(user) -> dict:
    entitlements = user_entitlements(user)
    keys = list(user.vulncult_api_keys.all())
    active_keys = [key for key in keys if key.is_usable]
    run_query = Run.objects.filter(owner=user)
    reports = [
        run.to_summary()
        for run in run_query.order_by("-created_at")[:100]
    ]
    # Get billing records for all user's organizations
    org_ids = OrganizationMembership.objects.filter(
        user=user, status=OrganizationMembership.Status.ACTIVE
    ).values_list("organization_id", flat=True)
    billing = [
        record.to_public()
        for record in BillingRecord.objects.filter(subscription__organization_id__in=org_ids)
        .select_related("subscription", "subscription__organization")
        .order_by("-issued_on", "-created_at")[:24]
    ]

    # Get user's primary organization (first active membership)
    membership = OrganizationMembership.objects.filter(
        user=user, status=OrganizationMembership.Status.ACTIVE
    ).select_related("organization").first()

    organization_data = None
    memberships_data = []
    membership_role = None

    if membership:
        org = membership.organization
        organization_data = {
            "id": str(org.id),
            "name": org.name,
            "slug": org.slug,
            "description": org.description,
            "status": org.status,
            "billingEmail": org.billing_email,
            "stripeCustomerId": org.stripe_customer_id,
            "paystackCustomerId": org.paystack_customer_id,
            "ownerId": str(org.owner_id),
            "createdAt": org.created_at.isoformat(),
            "updatedAt": org.updated_at.isoformat(),
        }
        membership_role = membership.role

        # Get all members of this organization
        members = OrganizationMembership.objects.filter(
            organization=org, status=OrganizationMembership.Status.ACTIVE
        ).select_related("user").order_by("-created_at")
        memberships_data = [
            {
                "id": str(m.id),
                "organizationId": str(m.organization_id),
                "userId": str(m.user_id),
                "user": {
                    "id": str(m.user.id),
                    "name": m.user.get_full_name() or m.user.email,
                    "email": m.user.email,
                },
                "role": m.role,
                "status": m.status,
                "invitedBy": str(m.invited_by_id) if m.invited_by_id else None,
                "joinedAt": m.joined_at.isoformat() if m.joined_at else None,
                "createdAt": m.created_at.isoformat(),
                "updatedAt": m.updated_at.isoformat(),
            }
            for m in members
        ]

    return {
        "user": _user_public(user),
        "profile": _profile_public(user),
        "subscription": subscription_public(user),
        "entitlements": entitlements,
        "keys": [key.to_public() for key in keys],
        "reports": reports,
        "reports_total": run_query.count(),
        "billing": billing,
        "checkout": _checkout_public(user),
        "limits": {
            "max_keys": settings.API_MAX_KEYS,
            "monthly_requests": entitlements["api_monthly_limit"],
        },
        "active_key_count": len(active_keys),
        "organization": organization_data,
        "memberships": memberships_data,
        "membershipRole": membership_role,
    }


def _too_many(limiter: RateLimiter | None = None) -> JsonResponse:
    response = error("too many attempts; wait before trying again", 429)
    if limiter:
        response.headers["X-RateLimit-Limit"] = str(limiter.get_limit())
        response.headers["X-RateLimit-Remaining"] = "0"
        response.headers["Retry-After"] = str(limiter.window)
    return response


@require_safe
@ensure_csrf_cookie
def session(request: HttpRequest) -> JsonResponse:
    if not request.user.is_authenticated:
        return JsonResponse({"authenticated": False, "user": None})
    return JsonResponse(
        {
            "authenticated": True,
            "user": _user_public(request.user),
            "entitlements": user_entitlements(request.user),
        }
    )


@require_POST
@require_same_origin
def register(request: HttpRequest) -> JsonResponse:
    if not auth_limiter.allow(client_address(request)):
        return _too_many(auth_limiter)
    try:
        payload = _payload(request)
    except ValueError as exc:
        return error(str(exc), 400)

    name = str(payload.get("name") or "").strip()[:150]
    email = str(payload.get("email") or "").strip().lower()[:254]
    company = str(payload.get("company") or "").strip()[:200]
    password = str(payload.get("password") or "")
    consent = payload.get("consent") is True
    marketing_opt_in = payload.get("marketing_opt_in") is True

    if not name:
        return error("your name is required", 400)
    if not email:
        return error("a valid email address is required", 400)
    try:
        validate_email(email)
    except ValidationError:
        return error("enter a valid email address", 400)
    if not consent:
        return error("accept the Terms and Privacy Policy to create an account", 400)
    if len(password) < 12:
        return error("password must be at least 12 characters", 400)
    if User.objects.filter(Q(username__iexact=email) | Q(email__iexact=email)).exists():
        return error("an account with that email already exists", 409)

    user = User(username=email, email=email, first_name=name)
    try:
        validate_password(password, user=user)
    except ValidationError as exc:
        return error(" ".join(exc.messages), 400)

    with transaction.atomic():
        user.set_password(password)
        user.save()
        CustomerProfile.objects.create(
            user=user,
            company=company,
            terms_version=settings.LEGAL_VERSION,
            terms_accepted_at=timezone.now(),
            marketing_opt_in=marketing_opt_in,
        )
        ConsentRecord.objects.create(
            user=user,
            email=email,
            visitor_hash=getattr(request, "vv_visitor_hash", "")[:64],
            kind=ConsentRecord.Kind.TERMS,
            granted=True,
            version=settings.LEGAL_VERSION,
            user_agent=request.META.get("HTTP_USER_AGENT", "")[:255],
        )
        ConsentRecord.objects.create(
            user=user,
            email=email,
            visitor_hash=getattr(request, "vv_visitor_hash", "")[:64],
            kind=ConsentRecord.Kind.MARKETING,
            granted=marketing_opt_in,
            version=settings.LEGAL_VERSION,
            user_agent=request.META.get("HTTP_USER_AGENT", "")[:255],
        )
    transaction.on_commit(
        lambda: threading.Thread(
            target=send_verification_email,
            args=(user,),
            daemon=True,
        ).start()
    )
    login(request, user)
    return JsonResponse(
        {
            "authenticated": True,
            "user": _user_public(user),
            "entitlements": user_entitlements(user),
        },
        status=201,
    )


@require_POST
@require_same_origin
def sign_in(request: HttpRequest) -> JsonResponse:
    if not auth_limiter.allow(client_address(request)):
        return _too_many(auth_limiter)
    try:
        payload = _payload(request)
    except ValueError as exc:
        return error(str(exc), 400)
    email = str(payload.get("email") or "").strip().lower()
    password = str(payload.get("password") or "")
    if not email or not password:
        return error("email and password are required", 400)
    login_key = f"login:{email}"
    if not login_limiter.allow(login_key):
        return _too_many(login_limiter)
    candidate = (
        User.objects.filter(Q(email__iexact=email) | Q(username__iexact=email))
        .order_by("id")
        .first()
    )
    user = (
        authenticate(request, username=candidate.username, password=password)
        if candidate is not None
        else None
    )
    if user is None:
        return error("invalid email or password", 401)
    if not user.is_active:
        return error("this account is disabled", 403)
    if user.is_staff:
        return JsonResponse(
            {
                "error": "VulnCult staff sign in through Control",
                "code": "staff_account",
            },
            status=403,
        )
    login_limiter.reset(login_key)
    login(request, user)
    return JsonResponse(
        {
            "authenticated": True,
            "user": _user_public(user),
            "entitlements": user_entitlements(user),
        }
    )


@require_POST
@require_same_origin
def password_reset_request(request: HttpRequest) -> JsonResponse:
    if not auth_limiter.allow(client_address(request)):
        return _too_many(auth_limiter)
    try:
        payload = _payload(request)
    except ValueError as exc:
        return error(str(exc), 400)
    email = str(payload.get("email") or "").strip().lower()[:254]
    if not email:
        return error("a valid email address is required", 400)
    try:
        validate_email(email)
    except ValidationError:
        return error("enter a valid email address", 400)
    user = (
        User.objects.filter(Q(email__iexact=email) | Q(username__iexact=email))
        .order_by("id")
        .first()
    )
    if user is not None and user.is_active and not user.is_staff:
        uid = urlsafe_base64_encode(force_bytes(user.pk))
        token = default_token_generator.make_token(user)
        reset_url = (
            f"{settings.SITE_URL}/reset-password"
            f"?uid={uid}&token={token}"
        )
        send_mail(
            "Reset your VulnCult password",
            (
                "Use the link below to choose a new password. The link expires after a short "
                "time and can only be used once.\n\n"
                f"{reset_url}\n\n"
                "If you did not request this, you can ignore this message."
            ),
            settings.DEFAULT_FROM_EMAIL,
            [email],
            fail_silently=True,
        )
    return JsonResponse({"ok": True}, status=202)


@require_POST
@require_same_origin
def password_reset_confirm(request: HttpRequest) -> JsonResponse:
    if not auth_limiter.allow(client_address(request)):
        return _too_many(auth_limiter)
    try:
        payload = _payload(request)
    except ValueError as exc:
        return error(str(exc), 400)
    uid = str(payload.get("uid") or "").strip()
    token = str(payload.get("token") or "").strip()
    password = str(payload.get("password") or "")
    try:
        user_id = urlsafe_base64_decode(uid).decode("utf-8")
    except (TypeError, ValueError, UnicodeDecodeError):
        return error("this reset link is invalid or has expired", 400)
    user = User.objects.filter(pk=user_id, is_active=True).first()
    if user is None or user.is_staff or not default_token_generator.check_token(user, token):
        return error("this reset link is invalid or has expired", 400)
    if len(password) < 12:
        return error("password must be at least 12 characters", 400)
    try:
        validate_password(password, user=user)
    except ValidationError as exc:
        return error(" ".join(exc.messages), 400)
    user.set_password(password)
    user.save(update_fields=["password"])
    return JsonResponse({"ok": True})


@require_POST
@require_same_origin
def resend_email_verification(request: HttpRequest) -> JsonResponse:
    user = _current_user(request)
    if user is None:
        return error("sign in required", 401)
    profile = CustomerProfile.objects.filter(user=user).first()
    if profile is not None and profile.email_verified_at is not None:
        return JsonResponse({"ok": True, "email_verified": True})
    if not key_limiter.allow(f"email-verification:{user.pk}"):
        return _too_many(key_limiter)
    send_verification_email(user)
    return JsonResponse({"ok": True, "email_verified": False}, status=202)


@require_POST
@require_same_origin
def verify_email(request: HttpRequest) -> JsonResponse:
    if not auth_limiter.allow(f"email-verification:{client_address(request)}"):
        return _too_many(auth_limiter)
    try:
        payload = _payload(request)
    except ValueError as exc:
        return error(str(exc), 400)
    token = str(payload.get("token") or "").strip()[:2048]
    if not token:
        return error("verification token is required", 400)
    try:
        data = signing.loads(
            token,
            salt=_EMAIL_VERIFICATION_SALT,
            max_age=settings.EMAIL_VERIFICATION_TIMEOUT,
        )
    except signing.BadSignature:
        return error("this verification link is invalid or has expired", 400)
    if not isinstance(data, dict):
        return error("this verification link is invalid or has expired", 400)
    try:
        user_id = int(data.get("uid"))
    except (TypeError, ValueError):
        return error("this verification link is invalid or has expired", 400)
    user = User.objects.filter(pk=user_id, is_active=True, is_staff=False).first()
    email = str(data.get("email") or "").strip().lower()
    if user is None or email != (user.email or user.username).lower():
        return error("this verification link is invalid or has expired", 400)
    profile, _ = CustomerProfile.objects.get_or_create(user=user)
    if profile.email_verified_at is None:
        profile.email_verified_at = timezone.now()
        profile.save(update_fields=["email_verified_at"])
    return JsonResponse({"ok": True, "email_verified": True})


@require_POST
@require_same_origin
def sign_out(request: HttpRequest) -> JsonResponse:
    logout(request)
    return JsonResponse({"ok": True})


def _current_user(request: HttpRequest):
    if not request.user.is_authenticated or request.user.is_staff:
        return None
    return request.user


@require_safe
def account(request: HttpRequest) -> JsonResponse:
    user = _current_user(request)
    if user is None:
        return error("sign in required", 401)
    return JsonResponse(_account_payload(user))


@require_safe
def account_analytics(request: HttpRequest) -> JsonResponse:
    user = _current_user(request)
    if user is None:
        return error("sign in required", 401)
    try:
        days = int(request.GET.get("days", "30"))
    except (TypeError, ValueError):
        days = 30
    return JsonResponse(build_account_analytics(user, days))


@require_POST
@require_same_origin
def create_api_key(request: HttpRequest) -> JsonResponse:
    user = _current_user(request)
    if user is None:
        return error("sign in required", 401)
    entitlements = user_entitlements(user)
    if not entitlements["api_access"]:
        return JsonResponse(
            {
                "error": "an active subscription that includes API access is required",
                "code": "subscription_required",
                "upgrade_url": "/pricing#plans",
            },
            status=403,
        )
    if settings.REQUIRE_VERIFIED_EMAIL:
        profile = CustomerProfile.objects.filter(user=user).first()
        if profile is None or profile.email_verified_at is None:
            return JsonResponse(
                {
                    "error": "verify your email address before creating an API key",
                    "code": "email_verification_required",
                },
                status=403,
            )
    if not key_limiter.allow(str(user.pk)):
        return error("too many key requests; wait before trying again", 429)
    now = timezone.now()
    active_keys = user.vulncult_api_keys.filter(
        is_active=True, revoked_at__isnull=True
    ).filter(Q(expires_at__isnull=True) | Q(expires_at__gt=now))
    if active_keys.count() >= settings.API_MAX_KEYS:
        return error(f"you can have up to {settings.API_MAX_KEYS} active API keys", 409)
    try:
        payload = _payload(request)
    except ValueError as exc:
        return error(str(exc), 400)
    name = str(payload.get("name") or "Default key").strip()[:80] or "Default key"
    expires_at = None
    raw_days = payload.get("expires_in_days")
    if raw_days not in (None, ""):
        try:
            days = int(raw_days)
        except (TypeError, ValueError):
            return error("expires_in_days must be an integer between 1 and 365", 400)
        if not 1 <= days <= 365:
            return error("expires_in_days must be between 1 and 365", 400)
        expires_at = timezone.now() + timedelta(days=days)
    key, secret = ApiKey.issue(
        user,
        name=name,
        monthly_limit=entitlements["api_monthly_limit"],
        expires_at=expires_at,
    )
    return JsonResponse({"key": key.to_public(), "secret": secret}, status=201)


@require_POST
@require_same_origin
def revoke_api_key(request: HttpRequest, key_id: str) -> JsonResponse:
    user = _current_user(request)
    if user is None:
        return error("sign in required", 401)
    key = user.vulncult_api_keys.filter(pk=key_id).first()
    if key is None:
        return error("API key not found", 404)
    if key.is_active:
        key.is_active = False
        key.revoked_at = timezone.now()
        key.save(update_fields=["is_active", "revoked_at"])
    return JsonResponse({"key": key.to_public()})


@require_safe
def usage(request: HttpRequest) -> JsonResponse:
    user = _current_user(request)
    if user is None:
        return error("sign in required", 401)
    rows = []
    for key in user.vulncult_api_keys.all():
        rows.append(key.to_public())
    return JsonResponse({"keys": rows, "entitlements": user_entitlements(user)})


@require_POST
@require_same_origin
def update_profile(request: HttpRequest) -> JsonResponse:
    user = _current_user(request)
    if user is None:
        return error("sign in required", 401)
    try:
        payload = _payload(request)
    except ValueError as exc:
        return error(str(exc), 400)
    name = str(payload.get("name") or "").strip()[:150]
    company = str(payload.get("company") or "").strip()[:200]
    marketing_opt_in = payload.get("marketing_opt_in") is True
    if not name:
        return error("your name is required", 400)
    user.first_name = name
    user.save(update_fields=["first_name"])
    profile, _ = CustomerProfile.objects.get_or_create(user=user)
    marketing_changed = profile.marketing_opt_in != marketing_opt_in
    profile.company = company
    profile.marketing_opt_in = marketing_opt_in
    profile.save(update_fields=["company", "marketing_opt_in"])
    if marketing_changed:
        ConsentRecord.objects.create(
            user=user,
            email=(user.email or "")[:254],
            visitor_hash=getattr(request, "vv_visitor_hash", "")[:64],
            kind=ConsentRecord.Kind.MARKETING,
            granted=marketing_opt_in,
            version=settings.LEGAL_VERSION,
            user_agent=request.META.get("HTTP_USER_AGENT", "")[:255],
        )
    return JsonResponse(_account_payload(user))


@require_POST
@require_same_origin
def change_password(request: HttpRequest) -> JsonResponse:
    user = _current_user(request)
    if user is None:
        return error("sign in required", 401)
    try:
        payload = _payload(request)
    except ValueError as exc:
        return error(str(exc), 400)
    current = str(payload.get("current_password") or "")
    new_password = str(payload.get("new_password") or "")
    if not user.check_password(current):
        return error("current password is incorrect", 400)
    if len(new_password) < 12:
        return error("new password must be at least 12 characters", 400)
    try:
        validate_password(new_password, user=user)
    except ValidationError as exc:
        return error(" ".join(exc.messages), 400)
    user.set_password(new_password)
    user.save(update_fields=["password"])
    update_session_auth_hash(request, user)
    return JsonResponse({"ok": True})


@require_POST
@require_same_origin
def delete_account(request: HttpRequest) -> JsonResponse:
    user = _current_user(request)
    if user is None:
        return error("sign in required", 401)
    try:
        payload = _payload(request)
    except ValueError as exc:
        return error(str(exc), 400)
    password = str(payload.get("password") or "")
    confirmation = str(payload.get("confirm") or "").strip().lower()
    if not user.check_password(password):
        return error("password is incorrect", 400)
    if confirmation != (user.email or "").lower():
        return error("type your account email to confirm deletion", 400)
    subscription = _billing_paystack_subscription(user)
    if (
        subscription is not None
        and subscription.provider_subscription_id
        and not subscription.cancel_at_period_end
        and not cancel_paystack_subscription(subscription)
    ):
        return JsonResponse(
            {
                "error": (
                    "could not cancel the active Paystack subscription; "
                    "cancel it or contact support before deleting the account"
                ),
                "code": "cancellation_unavailable",
            },
            status=409,
        )
    with transaction.atomic():
        Run.objects.filter(owner=user).delete()
        # Get user's organizations
        org_ids = OrganizationMembership.objects.filter(
            user=user, status=OrganizationMembership.Status.ACTIVE
        ).values_list("organization_id", flat=True)
        # Update subscriptions for these organizations (don't delete - tests expect them to remain)
        Subscription.objects.filter(organization_id__in=org_ids).update(
            contact_name="",
            contact_email="",
            notes="Deleted account",
        )
        # Delete organizations owned by this user (which also deletes memberships)
        Organization.objects.filter(owner=user).delete()
        user.delete()
    logout(request)
    return JsonResponse({"ok": True})


def _active_paystack_subscription(user):
    # Get user's organizations with active subscriptions
    from scanner.entitlements import get_user_organizations_with_subscriptions
    return get_user_organizations_with_subscriptions(user).filter(
        provider="paystack",
    ).first()


def _billing_paystack_subscription(user):
    from scanner.entitlements import get_user_organizations_with_billing_subscriptions
    return get_user_organizations_with_billing_subscriptions(user).filter(
        provider="paystack",
    ).first()


@require_POST
@require_same_origin
def cancel_subscription(request: HttpRequest) -> JsonResponse:
    user = _current_user(request)
    if user is None:
        return error("sign in required", 401)
    subscription = _billing_paystack_subscription(user)
    if subscription is None:
        return error("no Paystack subscription found", 404)
    try:
        payload = _payload(request)
    except ValueError as exc:
        return error(str(exc), 400)
    if subscription.cancel_at_period_end:
        return JsonResponse({"ok": True, "subscription": subscription.to_public()})
    if not cancel_paystack_subscription(subscription):
        return JsonResponse(
            {
                "error": "could not schedule cancellation; contact support",
                "code": "cancellation_unavailable",
            },
            status=503,
        )
    subscription.cancel_at_period_end = True
    subscription.cancel_requested_at = timezone.now()
    subscription.cancellation_reason = str(
        payload.get("reason") or ""
    ).strip()[:255]
    subscription.save(
        update_fields=[
            "cancel_at_period_end",
            "cancel_requested_at",
            "cancellation_reason",
            "updated_at",
        ]
    )
    return JsonResponse({"ok": True, "subscription": subscription.to_public()})


@require_POST
@require_same_origin
def resume_subscription(request: HttpRequest) -> JsonResponse:
    user = _current_user(request)
    if user is None:
        return error("sign in required", 401)
    subscription = _active_paystack_subscription(user)
    if subscription is None or not subscription.cancel_at_period_end:
        return error("no scheduled cancellation found", 404)
    if not subscription.is_current:
        return JsonResponse(
            {
                "error": "this subscription period has ended; choose a plan to continue",
                "code": "subscription_ended",
            },
            status=409,
        )
    if not enable_paystack_subscription(subscription):
        return JsonResponse(
            {
                "error": "could not resume automatically; use Manage payment details",
                "code": "resume_unavailable",
            },
            status=503,
        )
    subscription.cancel_at_period_end = False
    subscription.cancel_requested_at = None
    subscription.cancellation_reason = ""
    subscription.save(
        update_fields=[
            "cancel_at_period_end",
            "cancel_requested_at",
            "cancellation_reason",
            "updated_at",
        ]
    )
    return JsonResponse({"ok": True, "subscription": subscription.to_public()})


@require_POST
@require_same_origin
def manage_payment(request: HttpRequest) -> JsonResponse:
    user = _current_user(request)
    if user is None:
        return error("sign in required", 401)
    subscription = _billing_paystack_subscription(user)
    if subscription is None:
        return error("no Paystack subscription found", 404)
    url = paystack_manage_link(subscription)
    if not url:
        return JsonResponse(
            {
                "error": "payment management is unavailable; contact support",
                "code": "manage_unavailable",
            },
            status=503,
        )
    return JsonResponse({"url": url})


def _webhook_subscription_public(sub: WebhookSubscription) -> dict:
    return {
        "id": str(sub.id),
        "event_type": sub.event_type,
        "url": sub.url,
        "active": sub.is_active,
        "created_at": sub.created_at.isoformat(),
        "last_delivered_at": sub.last_delivered_at.isoformat() if sub.last_delivered_at else None,
        "delivery_attempts": sub.delivery_attempts,
        "max_delivery_attempts": sub.max_delivery_attempts,
    }

@require_safe
def webhook_subscriptions(request: HttpRequest) -> JsonResponse:
    user = _current_user(request)
    if user is None:
        return error("sign in required", 401)
    subs = user.webhook_subscriptions.order_by("-created_at")
    return JsonResponse(
        {
            "subscriptions": [_webhook_subscription_public(sub) for sub in subs],
            "event_types": WebhookSubscription.EventType.values,
        }
    )

@require_POST
@require_same_origin
def create_webhook_subscription(request: HttpRequest) -> JsonResponse:
    user = _current_user(request)
    if user is None:
        return error("sign in required", 401)
    entitlements = user_entitlements(user)
    if not entitlements["api_access"]:
        return JsonResponse(
            {
                "error": "an active subscription that includes API access is required",
                "code": "subscription_required",
                "upgrade_url": "/pricing#plans",
            },
            status=403,
        )
    if not key_limiter.allow(str(user.pk)):
        return error("too many requests; wait before trying again", 429)
    try:
        payload = _payload(request)
    except ValueError as exc:
        return error(str(exc), 400)

    event_type = str(payload.get("event_type") or "").strip()
    if event_type not in WebhookSubscription.EventType.values:
        return error("unknown event_type; choose one of the supported events", 400)
    url = str(payload.get("url") or "").strip()
    if not url.startswith("https://"):
        return error("webhook url must use https", 400)
    if len(url) > 500:
        return error("webhook url is too long", 400)
    if user.webhook_subscriptions.filter(is_active=True).count() >= 10:
        return error("you can have up to 10 active webhook subscriptions", 409)

    secret = secrets.token_urlsafe(32)
    sub = WebhookSubscription.objects.create(
        customer=user,
        event_type=event_type,
        url=url,
        secret=secret,
    )
    # Show the secret once at creation time, same convention as API keys.
    return JsonResponse(
        {"subscription": _webhook_subscription_public(sub), "secret": secret},
        status=201,
    )

@require_POST
@require_same_origin
def delete_webhook_subscription(request: HttpRequest, sub_id: str) -> JsonResponse:
    user = _current_user(request)
    if user is None:
        return error("sign in required", 401)
    sub = user.webhook_subscriptions.filter(pk=sub_id).first()
    if sub is None:
        return error("webhook subscription not found", 404)
    sub.is_active = False
    sub.save(update_fields=["is_active"])
    return JsonResponse({"ok": True})


# ---------------------------------------------------------------------------
# Organization management
# ---------------------------------------------------------------------------

@require_safe
def organizations_list(request: HttpRequest) -> JsonResponse:
    user = _current_user(request)
    if user is None:
        return error("sign in required", 401)
    memberships = OrganizationMembership.objects.filter(
        user=user, status=OrganizationMembership.Status.ACTIVE
    ).select_related("organization").order_by("-created_at")
    return JsonResponse({
        "organizations": [
            {
                "id": str(m.organization.id),
                "name": m.organization.name,
                "slug": m.organization.slug,
                "description": m.organization.description,
                "status": m.organization.status,
                "billingEmail": m.organization.billing_email,
                "stripeCustomerId": m.organization.stripe_customer_id,
                "paystackCustomerId": m.organization.paystack_customer_id,
                "ownerId": str(m.organization.owner_id),
                "createdAt": m.organization.created_at.isoformat(),
                "updatedAt": m.organization.updated_at.isoformat(),
                "role": m.role,
            }
            for m in memberships
        ]
    })


@require_POST
@require_same_origin
def organization_create(request: HttpRequest) -> JsonResponse:
    user = _current_user(request)
    if user is None:
        return error("sign in required", 401)
    try:
        payload = _payload(request)
    except ValueError as exc:
        return error(str(exc), 400)

    name = str(payload.get("name") or "").strip()[:200]
    slug = str(payload.get("slug") or "").strip()[:200].lower()
    description = str(payload.get("description") or "").strip()
    billing_email = str(payload.get("billingEmail") or "").strip()

    if not name:
        return error("name is required", 400)
    if not slug:
        return error("slug is required", 400)
    if not re.match(r"^[a-z0-9-]+$", slug):
        return error("slug may only contain lowercase letters, numbers, and hyphens", 400)
    if billing_email:
        try:
            validate_email(billing_email)
        except ValidationError:
            return error("invalid billing email", 400)

    if Organization.objects.filter(slug=slug).exists():
        return error("slug already taken", 409)

    org = Organization.objects.create(
        name=name,
        slug=slug,
        description=description,
        billing_email=billing_email,
        owner=user,
    )
    OrganizationMembership.objects.create(
        organization=org,
        user=user,
        role=OrganizationMembership.Role.OWNER,
        status=OrganizationMembership.Status.ACTIVE,
        joined_at=timezone.now(),
    )
    return JsonResponse({
        "organization": {
            "id": str(org.id),
            "name": org.name,
            "slug": org.slug,
            "description": org.description,
            "status": org.status,
            "billingEmail": org.billing_email,
            "stripeCustomerId": org.stripe_customer_id,
            "paystackCustomerId": org.paystack_customer_id,
            "ownerId": str(org.owner_id),
            "createdAt": org.created_at.isoformat(),
            "updatedAt": org.updated_at.isoformat(),
            "role": "owner",
        }
    }, status=201)


@require_safe
def organization_detail(request: HttpRequest, org_id: int) -> JsonResponse:
    user = _current_user(request)
    if user is None:
        return error("sign in required", 401)
    membership = OrganizationMembership.objects.filter(
        user=user, organization_id=org_id, status=OrganizationMembership.Status.ACTIVE
    ).select_related("organization").first()
    if not membership:
        return error("organization not found", 404)
    org = membership.organization
    return JsonResponse({
        "organization": {
            "id": str(org.id),
            "name": org.name,
            "slug": org.slug,
            "description": org.description,
            "status": org.status,
            "billingEmail": org.billing_email,
            "stripeCustomerId": org.stripe_customer_id,
            "paystackCustomerId": org.paystack_customer_id,
            "ownerId": str(org.owner_id),
            "createdAt": org.created_at.isoformat(),
            "updatedAt": org.updated_at.isoformat(),
            "role": membership.role,
        }
    })


@require_POST
@require_same_origin
def organization_member_create(request: HttpRequest, org_id: int) -> JsonResponse:
    user = _current_user(request)
    if user is None:
        return error("sign in required", 401)
    membership = OrganizationMembership.objects.filter(
        user=user, organization_id=org_id, status=OrganizationMembership.Status.ACTIVE
    ).first()
    if not membership or not membership.can_manage_members:
        return error("forbidden", 403)
    try:
        payload = _payload(request)
    except ValueError as exc:
        return error(str(exc), 400)

    email = str(payload.get("email") or "").strip().lower()[:254]
    role = str(payload.get("role") or "member").strip()
    if role not in OrganizationMembership.Role.values:
        return error("invalid role", 400)
    if not email:
        return error("email is required", 400)
    try:
        validate_email(email)
    except ValidationError:
        return error("invalid email", 400)

    invited_user = User.objects.filter(email=email).first()
    if invited_user:
        if OrganizationMembership.objects.filter(organization_id=org_id, user=invited_user).exists():
            return error("user is already a member", 409)
        new_membership = OrganizationMembership.objects.create(
            organization_id=org_id,
            user=invited_user,
            role=role,
            status=OrganizationMembership.Status.ACTIVE,
            invited_by=user,
            joined_at=timezone.now(),
        )
    else:
        # TODO: send invitation email
        new_membership = OrganizationMembership.objects.create(
            organization_id=org_id,
            user=user,  # placeholder - will be updated when user accepts
            role=role,
            status=OrganizationMembership.Status.PENDING,
            invited_by=user,
        )
    return JsonResponse({
        "membership": {
            "id": str(new_membership.id),
            "organizationId": str(new_membership.organization_id),
            "userId": str(new_membership.user_id),
            "user": {
                "id": str(new_membership.user.id),
                "name": new_membership.user.get_full_name() or new_membership.user.email,
                "email": new_membership.user.email,
            },
            "role": new_membership.role,
            "status": new_membership.status,
            "invitedBy": str(new_membership.invited_by_id) if new_membership.invited_by_id else None,
            "joinedAt": new_membership.joined_at.isoformat() if new_membership.joined_at else None,
            "createdAt": new_membership.created_at.isoformat(),
            "updatedAt": new_membership.updated_at.isoformat(),
        }
    }, status=201)


@require_safe
def organization_members_list(request: HttpRequest, org_id: int) -> JsonResponse:
    user = _current_user(request)
    if user is None:
        return error("sign in required", 401)
    membership = OrganizationMembership.objects.filter(
        user=user, organization_id=org_id, status=OrganizationMembership.Status.ACTIVE
    ).first()
    if not membership:
        return error("organization not found", 404)
    members = OrganizationMembership.objects.filter(
        organization_id=org_id, status=OrganizationMembership.Status.ACTIVE
    ).select_related("user", "invited_by").order_by("-created_at")
    return JsonResponse({
        "members": [
            {
                "id": str(m.id),
                "organizationId": str(m.organization_id),
                "userId": str(m.user_id),
                "user": {
                    "id": str(m.user.id),
                    "name": m.user.get_full_name() or m.user.email,
                    "email": m.user.email,
                },
                "role": m.role,
                "status": m.status,
                "invitedBy": str(m.invited_by_id) if m.invited_by_id else None,
                "joinedAt": m.joined_at.isoformat() if m.joined_at else None,
                "createdAt": m.created_at.isoformat(),
                "updatedAt": m.updated_at.isoformat(),
            }
            for m in members
        ]
    })


@require_POST
@require_same_origin
def organization_member_update(request: HttpRequest, org_id: int, member_id: int) -> JsonResponse:
    user = _current_user(request)
    if user is None:
        return error("sign in required", 401)
    membership = OrganizationMembership.objects.filter(
        user=user, organization_id=org_id, status=OrganizationMembership.Status.ACTIVE
    ).first()
    if not membership or not membership.can_manage_members:
        return error("forbidden", 403)
    try:
        payload = _payload(request)
    except ValueError as exc:
        return error(str(exc), 400)

    target = OrganizationMembership.objects.filter(id=member_id, organization_id=org_id).first()
    if not target:
        return error("member not found", 404)
    if target.user_id == user.id:
        return error("cannot modify your own membership", 400)
    if target.role == OrganizationMembership.Role.OWNER:
        return error("cannot modify owner", 400)

    role = str(payload.get("role") or "").strip()
    if role not in OrganizationMembership.Role.values:
        return error("invalid role", 400)
    target.role = role
    target.save(update_fields=["role", "updated_at"])
    return JsonResponse({
        "membership": {
            "id": str(target.id),
            "organizationId": str(target.organization_id),
            "userId": str(target.user_id),
            "user": {
                "id": str(target.user.id),
                "name": target.user.get_full_name() or target.user.email,
                "email": target.user.email,
            },
            "role": target.role,
            "status": target.status,
            "invitedBy": str(target.invited_by_id) if target.invited_by_id else None,
            "joinedAt": target.joined_at.isoformat() if target.joined_at else None,
            "createdAt": target.created_at.isoformat(),
            "updatedAt": target.updated_at.isoformat(),
        }
    })


@require_POST
@require_same_origin
def organization_member_delete(request: HttpRequest, org_id: int, member_id: int) -> JsonResponse:
    user = _current_user(request)
    if user is None:
        return error("sign in required", 401)
    membership = OrganizationMembership.objects.filter(
        user=user, organization_id=org_id, status=OrganizationMembership.Status.ACTIVE
    ).first()
    if not membership or not membership.can_manage_members:
        return error("forbidden", 403)
    target = OrganizationMembership.objects.filter(id=member_id, organization_id=org_id).first()
    if not target:
        return error("member not found", 404)
    if target.user_id == user.id:
        return error("cannot remove yourself", 400)
    if target.role == OrganizationMembership.Role.OWNER:
        return error("cannot remove owner", 400)
    target.delete()
    return JsonResponse({"ok": True})
