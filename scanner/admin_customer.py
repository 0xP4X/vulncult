"""Customer 360: everything staff need about one account on a single page.

Used by the account (User) change page in the admin. Every figure links to
the matching, pre-filtered list so staff can act on it.
"""
from __future__ import annotations

from urllib.parse import urlencode

from django.urls import reverse

from .models import (
    ApiKey,
    Asset,
    AuditLog,
    Finding,
    OrganizationMembership,
    Run,
    ScanSchedule,
    Subscription,
)

OPEN_FINDING_STATUSES = ("fail", "warn", "confirmed")


def _list_url(model, **filters) -> str:
    url = reverse(f"admin:{model._meta.app_label}_{model._meta.model_name}_changelist")
    return f"{url}?{urlencode(filters)}" if filters else url


def _change_url(obj) -> str:
    return reverse(f"admin:{obj._meta.app_label}_{obj._meta.model_name}_change", args=[obj.pk])


def customer_summary(user) -> dict:
    profile = getattr(user, "vulncult_profile", None)
    membership = (
        OrganizationMembership.objects.select_related("organization")
        .filter(user=user)
        .order_by("-joined_at", "-created_at")
        .first()
    )
    organization = membership.organization if membership else None
    subscription = None
    if organization is not None:
        subscription = (
            Subscription.objects.select_related("plan")
            .filter(organization=organization)
            .order_by("-started_on", "-pk")
            .first()
        )

    runs = Run.objects.filter(owner=user)
    latest_run = runs.order_by("-created_at").first()
    open_findings = Finding.objects.filter(run__owner=user, status__in=OPEN_FINDING_STATUSES).count()
    active_keys = ApiKey.objects.filter(user=user, is_active=True, revoked_at__isnull=True).count()

    audit_recent = list(AuditLog.objects.filter(actor_id=user.pk).order_by("-created_at")[:5])

    return {
        "verified": bool(profile and profile.email_verified_at),
        "verified_at": profile.email_verified_at if profile else None,
        "company": getattr(profile, "company", "") if profile else "",
        "organization": organization,
        "organization_url": _change_url(organization) if organization else None,
        "role": membership.get_role_display() if membership else None,
        "subscription": subscription,
        "subscription_url": _change_url(subscription) if subscription else None,
        "stats": [
            {
                "label": "Reports",
                "value": runs.count(),
                "detail": f"Last {latest_run.created_at:%d %b %Y}" if latest_run else "None yet",
                "url": _list_url(Run, owner__exact=user.pk),
            },
            {
                "label": "Open findings",
                "value": open_findings,
                "detail": "Fail, warn or confirmed",
                "url": _list_url(Finding, q=user.email) if user.email else _list_url(Finding),
            },
            {
                "label": "Assets",
                "value": Asset.objects.filter(owner=user).count(),
                "detail": "Tracked targets",
                "url": _list_url(Asset, owner__exact=user.pk),
            },
            {
                "label": "Schedules",
                "value": ScanSchedule.objects.filter(owner=user).count(),
                "detail": "Recurring scans",
                "url": _list_url(ScanSchedule, owner__exact=user.pk),
            },
            {
                "label": "API keys",
                "value": active_keys,
                "detail": "Active",
                "url": _list_url(ApiKey, user__exact=user.pk),
            },
        ],
        "audit_recent": audit_recent,
        "audit_url": _list_url(AuditLog, actor_id=user.pk),
        "latest_run": latest_run,
        "latest_run_url": _change_url(latest_run) if latest_run else None,
    }
