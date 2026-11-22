from __future__ import annotations

import hashlib
import hmac
import json
import logging
import secrets
import time
from datetime import date, datetime, timedelta
from decimal import Decimal, InvalidOperation
from typing import Any
from urllib.parse import parse_qsl, quote, urlencode, urlsplit, urlunsplit

import requests
from django.conf import settings
from django.contrib.auth import get_user_model
from django.db import transaction
from django.http import HttpRequest, JsonResponse
from django.shortcuts import redirect
from django.utils import timezone
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_GET, require_POST

from scanner.entitlements import subscription_blocking_checkout
from scanner.models import BillingRecord, CheckoutIntent, Organization, OrganizationMembership, PaymentEvent, Plan, Subscription
from scanner.services import checkout_limiter
from scanner.views import error, require_same_origin

logger = logging.getLogger(__name__)


def safe_local_path(value: Any, fallback: str = "/account") -> str:
    """Return a same-site path, rejecting absolute and protocol-relative URLs."""
    if not isinstance(value, str):
        return fallback
    candidate = value.strip()
    if (
        not candidate.startswith("/")
        or candidate.startswith("//")
        or "\\" in candidate
        or any(ord(character) < 32 for character in candidate)
    ):
        return fallback
    parts = urlsplit(candidate)
    if parts.scheme or parts.netloc:
        return fallback
    return candidate[:500]


def with_query(path: str, **values: str) -> str:
    parts = urlsplit(safe_local_path(path))
    query = dict(parse_qsl(parts.query, keep_blank_values=True))
    query.update(values)
    return urlunsplit(("", "", parts.path, urlencode(query), parts.fragment))


def paystack_configured() -> bool:
    return bool(settings.PAYSTACK_SECRET_KEY)


def valid_paystack_signature(payload: bytes, signature: str, secret: str) -> bool:
    if not payload or not signature or not secret:
        return False
    expected = hmac.new(secret.encode("utf-8"), payload, hashlib.sha512).hexdigest()
    return hmac.compare_digest(expected, signature.strip())


def _paystack_request(method: str, path: str, payload: dict | None = None):
    headers = {
        "Authorization": f"Bearer {settings.PAYSTACK_SECRET_KEY}",
        "Content-Type": "application/json",
    }
    url = f"{settings.PAYSTACK_API_BASE}{path}"
    if method.upper() == "GET":
        return requests.get(url, headers=headers, timeout=20)
    return requests.post(url, json=payload or {}, headers=headers, timeout=20)


def _paystack_amount(value: Any) -> int:
    try:
        amount = Decimal(str(value or 0)) * Decimal("100")
        return int(amount.quantize(Decimal("1")))
    except (InvalidOperation, ValueError, TypeError):
        return 0


def _paystack_date(value: Any) -> date | None:
    if not value:
        return None
    if isinstance(value, datetime):
        return value.date()
    try:
        return date.fromisoformat(str(value)[:10])
    except ValueError:
        return None


def _paystack_metadata(data: dict) -> dict:
    metadata = data.get("metadata")
    return metadata if isinstance(metadata, dict) else {}


def _paystack_user(data: dict, metadata: dict | None = None):
    metadata = metadata or _paystack_metadata(data)
    user_id = metadata.get("user_id")
    if user_id:
        try:
            user = get_user_model().objects.filter(pk=int(user_id)).first()
        except (TypeError, ValueError):
            user = None
        if user is not None:
            return user
    customer = data.get("customer") if isinstance(data.get("customer"), dict) else {}
    email = str(customer.get("email") or data.get("email") or "").strip().lower()
    if not email:
        return None
    return get_user_model().objects.filter(email__iexact=email).first()


def _paystack_plan(data: dict, metadata: dict | None = None) -> Plan | None:
    metadata = metadata or _paystack_metadata(data)
    slug = str(metadata.get("plan_slug") or "").strip()
    if slug:
        plan = Plan.objects.filter(slug=slug, is_active=True).first()
        if plan is not None:
            return plan
    plan_data = data.get("plan") if isinstance(data.get("plan"), dict) else {}
    code = str(plan_data.get("plan_code") or data.get("plan") or "").strip()
    if code:
        return Plan.objects.filter(paystack_plan_code=code, is_active=True).first()
    return None


def _activate_subscription(
    user,
    plan: Plan,
    data: dict,
    *,
    reference: str,
) -> Subscription:
    plan_data = data.get("plan") if isinstance(data.get("plan"), dict) else {}
    customer = data.get("customer") if isinstance(data.get("customer"), dict) else {}
    subscription_code = str(
        data.get("subscription_code")
        or data.get("subscription")
        or (plan_data.get("subscription_code") if isinstance(plan_data, dict) else "")
        or ""
    ).strip()
    email_token = str(data.get("email_token") or "").strip()

    subscription = None
    if subscription_code:
        subscription = Subscription.objects.filter(
            provider="paystack", provider_subscription_id=subscription_code
        ).first()
    if subscription is None:
        subscription = (
            Subscription.objects.filter(organization__owner=user, provider="paystack")
            .order_by("-created_at")
            .first()
        )
    if subscription is None:
        subscription = Subscription(plan=plan)

    profile = getattr(user, "vulncult_profile", None)
    organization_name = (
        getattr(user, "first_name", "") or ""
    )[:200]
    # Get or create organization for the user
    org = Organization.objects.filter(
        owner=user, status=Organization.Status.ACTIVE
    ).first()
    if not org:
        # Create organization for the user if none exists
        org = Organization.objects.create(
            name="Customer",
            slug="customer",
            owner=user,
            status=Organization.Status.ACTIVE,
        )
    # Ensure user has membership in the organization
    OrganizationMembership.objects.get_or_create(
        organization=org,
        user=user,
        defaults={
            "role": OrganizationMembership.Role.OWNER,
            "status": OrganizationMembership.Status.ACTIVE,
            "joined_at": timezone.now(),
        }
    )
    subscription.organization = org
    subscription.contact_name = (user.first_name or "").strip()[:150]
    subscription.contact_email = (user.email or user.username)[:254]
    subscription.plan = plan
    subscription.status = Subscription.Status.ACTIVE
    subscription.monthly_amount = plan.monthly_price
    subscription.currency = str(data.get("currency") or plan.currency).upper()[:3]
    subscription.provider = "paystack"
    subscription.provider_customer_id = str(customer.get("customer_code") or "")[:128]
    subscription.provider_subscription_id = (
        subscription_code or subscription.provider_subscription_id or reference
    )[:128]
    if email_token:
        subscription.provider_email_token = email_token[:128]
    subscription.started_on = timezone.localdate()
    subscription.current_period_end = (
        _paystack_date(data.get("next_payment_date"))
        or timezone.localdate() + timedelta(days=30)
    )
    subscription.cancel_at_period_end = False
    subscription.cancel_requested_at = None
    subscription.cancellation_reason = ""
    subscription.canceled_on = None
    subscription.save()

    amount = Decimal(str(int(data.get("amount") or 0))) / Decimal("100")
    BillingRecord.objects.get_or_create(
        provider_invoice_id=reference[:128],
        defaults={
            "subscription": subscription,
            "description": f"{plan.name} subscription"[:255],
            "amount": amount.quantize(Decimal("0.01")),
            "currency": subscription.currency,
            "status": BillingRecord.Status.PAID,
            "issued_on": timezone.localdate(),
            "paid_on": timezone.localdate(),
            "reference": reference[:128],
        },
    )
    if plan.api_monthly_limit:
        user.vulncult_api_keys.filter(is_active=True, revoked_at__isnull=True).update(
            monthly_limit=plan.api_monthly_limit
        )
    return subscription


def _complete_checkout(intent: CheckoutIntent, data: dict) -> Subscription | None:
    metadata = _paystack_metadata(data)
    if intent.status == CheckoutIntent.Status.PAID and intent.subscription_id:
        return intent.subscription
    expected = _paystack_amount(intent.amount)
    paid = int(data.get("amount") or 0)
    currency = str(data.get("currency") or "").upper()
    if data.get("status") != "success" or paid < expected or currency != intent.currency.upper():
        intent.status = CheckoutIntent.Status.FAILED
        intent.metadata = {**(intent.metadata or {}), "failure": "verification mismatch"}
        intent.save(update_fields=["status", "metadata"])
        return None
    reference = str(data.get("reference") or intent.reference)
    subscription = _activate_subscription(intent.user, intent.plan, data, reference=reference)
    intent.status = CheckoutIntent.Status.PAID
    intent.provider_transaction_id = str(data.get("id") or "")[:128]
    intent.subscription = subscription
    intent.completed_at = timezone.now()
    intent.metadata = {**(intent.metadata or {}), "paystack": metadata}
    intent.save(
        update_fields=[
            "status",
            "provider_transaction_id",
            "subscription",
            "completed_at",
            "metadata",
        ]
    )
    return subscription


def handle_paystack_charge_success(event: dict) -> str:
    data = event.get("data") if isinstance(event.get("data"), dict) else {}
    if str(data.get("status") or "").lower() != "success":
        return "ignored: charge not successful"
    reference = str(data.get("reference") or "").strip()
    intent = (
        CheckoutIntent.objects.filter(reference=reference)
        .select_related("user", "plan", "subscription")
        .first()
        if reference
        else None
    )
    if intent is not None:
        subscription = _complete_checkout(intent, data)
        if subscription is None:
            return "ignored: payment verification mismatch"
        return f"subscription:{subscription.id}:active"
    metadata = _paystack_metadata(data)
    user = _paystack_user(data, metadata)
    plan = _paystack_plan(data, metadata)
    if user is None or plan is None:
        return "ignored: missing customer or plan"
    # Use the intent's user (which has the organization) to create/find subscription
    subscription = _activate_subscription(user, plan, data, reference=reference or f"paystack-{data.get('id')}")
    return f"subscription:{subscription.id}:active"


def handle_paystack_subscription_create(event: dict) -> str:
    data = event.get("data") if isinstance(event.get("data"), dict) else {}
    customer = data.get("customer") if isinstance(data.get("customer"), dict) else {}
    email = str(customer.get("email") or "").strip().lower()
    user = get_user_model().objects.filter(email__iexact=email).first() if email else None
    if user is None:
        return "ignored: customer not found"
    plan_data = data.get("plan") if isinstance(data.get("plan"), dict) else {}
    plan = Plan.objects.filter(
        paystack_plan_code=str(plan_data.get("plan_code") or ""), is_active=True
    ).first()
    subscription = Subscription.objects.filter(
        provider="paystack", provider_subscription_id=str(data.get("subscription_code") or "")
    ).first()
    if subscription is None:
        subscription = (
            Subscription.objects.filter(organization__owner=user, provider="paystack")
            .order_by("-created_at")
            .first()
        )
    if subscription is None:
        if plan is None:
            return "ignored: plan not recognized"
        subscription = Subscription(
            plan=plan,
            monthly_amount=plan.monthly_price,
            currency=plan.currency,
        )
    if plan is not None:
        subscription.plan = plan
        subscription.monthly_amount = plan.monthly_price
        subscription.currency = plan.currency
    profile = getattr(user, "vulncult_profile", None)
    subscription.user = user
    org = Organization.objects.filter(
        owner=user, status=Organization.Status.ACTIVE
    ).first()
    if not org:
        org = Organization.objects.create(
            name="Customer",
            slug="customer",
            owner=user,
            status=Organization.Status.ACTIVE,
        )
    # Ensure user has membership in the organization
    OrganizationMembership.objects.get_or_create(
        organization=org,
        user=user,
        defaults={
            "role": OrganizationMembership.Role.OWNER,
            "status": OrganizationMembership.Status.ACTIVE,
            "joined_at": timezone.now(),
        }
    )
    subscription.organization = org
    subscription.contact_name = (user.first_name or "").strip()[:150]
    subscription.contact_email = (user.email or user.username)[:254]
    subscription.provider = "paystack"
    subscription.status = Subscription.Status.ACTIVE
    subscription.provider_subscription_id = str(data.get("subscription_code") or "")[:128]
    subscription.provider_email_token = str(data.get("email_token") or "")[:128]
    subscription.provider_customer_id = str(customer.get("customer_code") or "")[:128]
    subscription.started_on = _paystack_date(data.get("created_at")) or subscription.started_on
    subscription.current_period_end = (
        _paystack_date(data.get("next_payment_date")) or subscription.current_period_end
    )
    subscription.cancel_at_period_end = False
    subscription.cancel_requested_at = None
    subscription.cancellation_reason = ""
    subscription.canceled_on = None
    subscription.save()
    return f"subscription:{subscription.id}:active"


def _paystack_subscription_from_event(event: dict) -> Subscription | None:
    data = event.get("data") if isinstance(event.get("data"), dict) else {}
    return Subscription.objects.filter(
        provider="paystack",
        provider_subscription_id=str(data.get("subscription_code") or ""),
    ).first()


def handle_paystack_subscription_not_renew(event: dict) -> str:
    subscription = _paystack_subscription_from_event(event)
    if subscription is None:
        return "ignored: subscription not found"
    subscription.cancel_at_period_end = True
    subscription.cancel_requested_at = (
        subscription.cancel_requested_at or timezone.now()
    )
    subscription.save(
        update_fields=["cancel_at_period_end", "cancel_requested_at", "updated_at"]
    )
    return f"subscription:{subscription.id}:cancels_at_period_end"


def handle_paystack_subscription_disable(event: dict) -> str:
    subscription = _paystack_subscription_from_event(event)
    if subscription is None:
        return "ignored: subscription not found"
    today = timezone.localdate()
    subscription.cancel_at_period_end = True
    subscription.cancel_requested_at = (
        subscription.cancel_requested_at or timezone.now()
    )
    if subscription.current_period_end is None or subscription.current_period_end <= today:
        subscription.status = Subscription.Status.CANCELED
        subscription.canceled_on = today
        result = "canceled"
    else:
        result = "cancels_at_period_end"
    subscription.save(
        update_fields=[
            "status",
            "cancel_at_period_end",
            "cancel_requested_at",
            "canceled_on",
            "updated_at",
        ]
    )
    return f"subscription:{subscription.id}:{result}"


def handle_paystack_subscription_enable(event: dict) -> str:
    subscription = _paystack_subscription_from_event(event)
    if subscription is None:
        return "ignored: subscription not found"
    data = event.get("data") if isinstance(event.get("data"), dict) else {}
    subscription.status = Subscription.Status.ACTIVE
    subscription.cancel_at_period_end = False
    subscription.cancel_requested_at = None
    subscription.cancellation_reason = ""
    subscription.canceled_on = None
    subscription.current_period_end = (
        _paystack_date(data.get("next_payment_date")) or subscription.current_period_end
    )
    subscription.save(
        update_fields=[
            "status",
            "cancel_at_period_end",
            "cancel_requested_at",
            "cancellation_reason",
            "canceled_on",
            "current_period_end",
            "updated_at",
        ]
    )
    return f"subscription:{subscription.id}:active"


def handle_paystack_invoice_failed(event: dict) -> str:
    data = event.get("data") if isinstance(event.get("data"), dict) else {}
    subscription = Subscription.objects.filter(
        provider="paystack",
        provider_subscription_id=str(data.get("subscription_code") or ""),
    ).first()
    if subscription is None:
        subscription = (
            Subscription.objects.filter(
                provider="paystack",
                contact_email__iexact=str(
                    (data.get("customer") or {}).get("email")
                    if isinstance(data.get("customer"), dict)
                    else ""
                ),
            )
            .order_by("-created_at")
            .first()
        )
    if subscription is None:
        return "ignored: subscription not found"
    subscription.status = Subscription.Status.PAST_DUE
    subscription.save(update_fields=["status", "updated_at"])
    return f"subscription:{subscription.id}:past_due"


def cancel_paystack_subscription(subscription: Subscription) -> bool:
    if (
        not paystack_configured()
        or not subscription.provider_subscription_id
        or not subscription.provider_email_token
    ):
        return False
    try:
        response = _paystack_request(
            "POST",
            "/subscription/disable",
            {
                "code": subscription.provider_subscription_id,
                "token": subscription.provider_email_token,
            },
        )
    except requests.RequestException:
        logger.exception("paystack subscription cancellation failed")
        return False
    if response.status_code >= 400:
        logger.warning("paystack cancellation rejected: %s", response.status_code)
        return False
    try:
        body = response.json()
    except ValueError:
        return False
    return bool(isinstance(body, dict) and body.get("status"))


def enable_paystack_subscription(subscription: Subscription) -> bool:
    if (
        not paystack_configured()
        or not subscription.provider_subscription_id
        or not subscription.provider_email_token
    ):
        return False
    try:
        response = _paystack_request(
            "POST",
            "/subscription/enable",
            {
                "code": subscription.provider_subscription_id,
                "token": subscription.provider_email_token,
            },
        )
    except requests.RequestException:
        logger.exception("paystack subscription reactivation failed")
        return False
    if response.status_code >= 400:
        logger.warning("paystack reactivation rejected: %s", response.status_code)
        return False
    try:
        body = response.json()
    except ValueError:
        return False
    return bool(isinstance(body, dict) and body.get("status"))


def paystack_manage_link(subscription: Subscription) -> str:
    if not paystack_configured() or not subscription.provider_subscription_id:
        return ""
    try:
        response = _paystack_request(
            "GET",
            f"/subscription/{quote(subscription.provider_subscription_id)}/manage/link",
        )
    except requests.RequestException:
        logger.exception("paystack manage link request failed")
        return ""
    if response.status_code >= 400:
        return ""
    try:
        body = response.json()
    except ValueError:
        return ""
    data = body.get("data") if isinstance(body, dict) else None
    link = str((data or {}).get("link") or "") if isinstance(data, dict) else ""
    return link if link.startswith("https://") else ""


PAYSTACK_HANDLERS = {
    "charge.success": handle_paystack_charge_success,
    "subscription.create": handle_paystack_subscription_create,
    "subscription.not_renew": handle_paystack_subscription_not_renew,
    "subscription.disable": handle_paystack_subscription_disable,
    "subscription.enable": handle_paystack_subscription_enable,
    "invoice.payment_failed": handle_paystack_invoice_failed,
}


@csrf_exempt
@require_POST
def paystack_webhook(request: HttpRequest) -> JsonResponse:
    if not paystack_configured():
        return error("paystack is not configured", 503)
    payload = request.body
    if len(payload) > 1024 * 1024:
        return error("payload too large", 413)
    signature = request.META.get("HTTP_X_PAYSTACK_SIGNATURE", "")
    if not valid_paystack_signature(payload, signature, settings.PAYSTACK_SECRET_KEY):
        return error("invalid signature", 400)
    try:
        event = json.loads(payload or b"{}")
    except (TypeError, ValueError, UnicodeDecodeError):
        return error("invalid JSON", 400)
    if not isinstance(event, dict):
        return error("invalid event", 400)
    event_type = str(event.get("event") or "").strip()
    data = event.get("data") if isinstance(event.get("data"), dict) else {}
    key = (
        data.get("id")
        or data.get("reference")
        or data.get("subscription_code")
        or hashlib.sha256(payload).hexdigest()[:32]
    )
    event_id = f"paystack:{event_type}:{key}"[:128]

    payment_event, created = PaymentEvent.objects.get_or_create(
        event_id=event_id,
        defaults={
            "provider": "paystack",
            "event_type": event_type,
            "status": "processing",
            "payload": event,
        },
    )
    if not created and payment_event.status == "processed":
        return JsonResponse({"received": True, "duplicate": True})
    if not created:
        payment_event.status = "processing"
        payment_event.error = ""
        payment_event.save(update_fields=["status", "error"])

    handler = PAYSTACK_HANDLERS.get(event_type)
    if handler is None:
        payment_event.status = "ignored"
        payment_event.processed_at = timezone.now()
        payment_event.save(update_fields=["status", "processed_at"])
        return JsonResponse({"received": True, "ignored": True})

    try:
        result = handler(event)
        payment_event.status = "processed"
        payment_event.error = result[:1000]
        payment_event.processed_at = timezone.now()
        payment_event.save(update_fields=["status", "error", "processed_at"])
    except Exception:
        logger.exception("paystack webhook processing failed for %s", event_id)
        payment_event.status = "failed"
        payment_event.error = "processing failed"
        payment_event.save(update_fields=["status", "error"])
        return error("webhook processing failed", 500)
    return JsonResponse({"received": True})


@require_GET
def paystack_callback(request: HttpRequest):
    reference = str(request.GET.get("reference") or request.GET.get("trxref") or "").strip()
    intent = CheckoutIntent.objects.filter(reference=reference).first() if reference else None
    return_to = safe_local_path(
        (intent.metadata or {}).get("return_to") if intent is not None else None,
        "/account/billing",
    )
    if not reference:
        return redirect(with_query(return_to, payment="failed"))
    if not paystack_configured():
        return redirect(with_query(return_to, payment="failed"))
    try:
        response = _paystack_request("GET", f"/transaction/verify/{quote(reference)}")
    except requests.RequestException:
        logger.exception("paystack verification request failed")
        return redirect(with_query(return_to, payment="failed"))
    if response.status_code >= 400:
        return redirect(with_query(return_to, payment="failed"))
    try:
        body = response.json()
    except ValueError:
        return redirect(with_query(return_to, payment="failed"))
    data = body.get("data") if isinstance(body, dict) else None
    if not isinstance(data, dict) or str(data.get("status") or "").lower() != "success":
        if intent is not None and intent.status == CheckoutIntent.Status.PENDING:
            intent.status = CheckoutIntent.Status.FAILED
            intent.save(update_fields=["status"])
        return redirect(with_query(return_to, payment="failed"))
    if intent is not None:
        subscription = _complete_checkout(intent, data)
        if subscription is None:
            return redirect(with_query(return_to, payment="failed"))
    else:
        result = handle_paystack_charge_success({"event": "charge.success", "data": data})
        if result.startswith("ignored"):
            return redirect(with_query(return_to, payment="failed"))
    return redirect(with_query(return_to, payment="success"))


@require_POST
@require_same_origin
def create_checkout(request: HttpRequest) -> JsonResponse:
    if not request.user.is_authenticated:
        return JsonResponse(
            {"error": "sign in to subscribe", "code": "authentication_required"},
            status=401,
        )
    if not checkout_limiter.allow(request.META.get("REMOTE_ADDR") or "unknown"):
        return error("too many checkout attempts", 429)
    if not settings.PAYSTACK_ENABLED or not paystack_configured():
        return JsonResponse(
            {"error": "online checkout is not enabled", "code": "payments_not_configured"},
            status=503,
        )
    try:
        payload = json.loads(request.body or b"{}")
    except (TypeError, ValueError, UnicodeDecodeError):
        return error("invalid JSON body", 400)
    if not isinstance(payload, dict):
        return error("JSON body must be an object", 400)
    plan = Plan.objects.filter(
        slug=str(payload.get("plan") or "").strip(), is_active=True
    ).first()
    if plan is None:
        return error("unknown plan", 400)
    if not plan.paystack_plan_code or not plan.includes_full_report:
        return JsonResponse(
            {"error": "this plan is not available for online checkout", "code": "plan_not_configured"},
            status=503,
        )
    if _paystack_amount(plan.monthly_price) <= 0:
        return error("this plan does not have a valid price", 503)
    existing = subscription_blocking_checkout(request.user)
    if existing is not None:
        if existing.status == Subscription.Status.PAST_DUE:
            return JsonResponse(
                {
                    "error": "your last payment failed; update payment details before starting a new subscription",
                    "code": "past_due",
                },
                status=409,
            )
        return JsonResponse(
            {"error": "your account already has an active subscription", "code": "already_subscribed"},
            status=409,
        )

    reference = f"vc_{secrets.token_hex(12)}"
    profile = getattr(request.user, "vulncult_profile", None)
    return_to = safe_local_path(
        payload.get("return_to"),
        "/account/billing",
    )
    intent = CheckoutIntent.objects.create(
        user=request.user,
        plan=plan,
        reference=reference,
        amount=plan.monthly_price,
        currency=plan.currency,
        metadata={
            "user_id": request.user.pk,
            "plan_slug": plan.slug,
            "company": getattr(profile, "company", ""),
            "return_to": return_to,
        },
    )
    data = {
        "email": request.user.email or request.user.username,
        "amount": _paystack_amount(plan.monthly_price),
        "currency": plan.currency,
        "plan": plan.paystack_plan_code,
        "reference": reference,
        "callback_url": settings.PAYSTACK_CALLBACK_URL,
        "metadata": intent.metadata,
    }
    try:
        response = _paystack_request("POST", "/transaction/initialize", data)
    except requests.RequestException:
        logger.exception("paystack checkout initialization failed")
        intent.status = CheckoutIntent.Status.FAILED
        intent.save(update_fields=["status"])
        return error("payment provider is unavailable", 502)
    if response.status_code >= 400:
        logger.warning("paystack checkout rejected: %s", response.status_code)
        intent.status = CheckoutIntent.Status.FAILED
        intent.save(update_fields=["status"])
        return error("payment provider rejected the request", 502)
    try:
        body = response.json()
    except ValueError:
        intent.status = CheckoutIntent.Status.FAILED
        intent.save(update_fields=["status"])
        return error("invalid payment provider response", 502)
    result = body.get("data") if isinstance(body, dict) else None
    url = str((result or {}).get("authorization_url") or "")
    if not isinstance(body, dict) or not body.get("status") or not url.startswith("https://"):
        intent.status = CheckoutIntent.Status.FAILED
        intent.save(update_fields=["status"])
        return error("invalid payment provider response", 502)
    intent.authorization_url = url[:500]
    intent.save(update_fields=["authorization_url"])
    return JsonResponse({"url": url, "reference": reference})
