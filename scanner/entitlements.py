from __future__ import annotations

from datetime import date

from django.db.models import Q
from django.utils import timezone

from scanner.models import Subscription, OrganizationMembership

ACTIVE_STATUSES = (Subscription.Status.ACTIVE, Subscription.Status.TRIALING)
BILLING_STATUSES = (*ACTIVE_STATUSES, Subscription.Status.PAST_DUE)


def get_user_organizations(user):
    """Get all organizations the user is an active member of."""
    if not getattr(user, "is_authenticated", False):
        return OrganizationMembership.objects.none()
    return OrganizationMembership.objects.filter(
        user=user, status=OrganizationMembership.Status.ACTIVE
    ).select_related("organization")


def get_user_organizations_with_subscriptions(user):
    """Get organizations the user belongs to that have active subscriptions."""
    if not getattr(user, "is_authenticated", False):
        return Subscription.objects.none()
    org_memberships = OrganizationMembership.objects.filter(
        user=user, status=OrganizationMembership.Status.ACTIVE
    ).values_list("organization_id", flat=True)
    return Subscription.objects.filter(
        organization_id__in=org_memberships,
        status__in=ACTIVE_STATUSES
    ).select_related("plan", "organization")


def get_user_organizations_with_billing_subscriptions(user):
    """Get organizations the user belongs to that have active or billing subscriptions (including past_due)."""
    if not getattr(user, "is_authenticated", False):
        return Subscription.objects.none()
    org_memberships = OrganizationMembership.objects.filter(
        user=user, status=OrganizationMembership.Status.ACTIVE
    ).values_list("organization_id", flat=True)
    return Subscription.objects.filter(
        organization_id__in=org_memberships,
        status__in=BILLING_STATUSES
    ).select_related("plan", "organization")


def latest_subscription(user):
    """Get the most recent subscription across all user's organizations."""
    subs = get_user_organizations_with_subscriptions(user)
    return subs.order_by("-created_at").first()


def billing_subscription(user):
    if not getattr(user, "is_authenticated", False):
        return None
    subscriptions = get_user_organizations_with_billing_subscriptions(user)
    active = (
        subscriptions.filter(status__in=ACTIVE_STATUSES)
        .filter(
            Q(current_period_end__isnull=True)
            | Q(current_period_end__gte=timezone.localdate())
        )
        .order_by("-created_at")
        .first()
    )
    if active is not None:
        return active
    past_due = subscriptions.filter(status=Subscription.Status.PAST_DUE).order_by(
        "-created_at"
    ).first()
    if past_due is not None:
        return past_due
    return subscriptions.filter(status__in=ACTIVE_STATUSES).order_by(
        "-created_at"
    ).first()


def past_due_grace_ends_on(subscription) -> date | None:
    return subscription.grace_ends_on


def current_subscription(user):
    subscription = billing_subscription(user)
    if subscription is None or not subscription.has_access:
        return None
    return subscription


def subscription_blocking_checkout(user):
    subscription = billing_subscription(user)
    if subscription is None:
        return None
    if subscription.status == Subscription.Status.PAST_DUE:
        return subscription
    return subscription if subscription.has_access else None


def user_entitlements(user) -> dict:
    authenticated = bool(getattr(user, "is_authenticated", False))
    staff = bool(authenticated and getattr(user, "is_staff", False))
    subscription = current_subscription(user)
    plan = subscription.plan if subscription is not None else None
    paid = subscription is not None and plan is not None
    full_report = staff or bool(paid and plan.includes_full_report)
    report_export = staff or bool(paid and plan.includes_report_export)
    api_access = staff or bool(paid and plan.includes_api_access)
    if staff:
        api_limit = 100000
    elif api_access and plan is not None:
        api_limit = plan.api_monthly_limit
    else:
        api_limit = 0
    return {
        "authenticated": authenticated,
        "staff": staff,
        "subscriber": paid,
        "plan": subscription.plan.slug if subscription and subscription.plan else "",
        "plan_name": subscription.plan.name if subscription and subscription.plan else "Free",
        "status": subscription.status if subscription is not None else "",
        "current_period_end": (
            subscription.current_period_end.isoformat()
            if subscription is not None and subscription.current_period_end
            else None
        ),
        "full_report": full_report,
        "report_export": report_export,
        "api_access": api_access,
        "api_monthly_limit": api_limit,
    }


def has_full_report(user) -> bool:
    return bool(user_entitlements(user)["full_report"])


def has_report_export(user) -> bool:
    return bool(user_entitlements(user)["report_export"])


def has_api_access(user) -> bool:
    return bool(user_entitlements(user)["api_access"])


def subscription_public(user) -> dict | None:
    subscription = billing_subscription(user)
    return subscription.to_public() if subscription is not None else None
