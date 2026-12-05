"""Shared building blocks for the Control dashboards.

Everything here is derived from the existing snapshots (business, traffic,
security) or from direct queries, so every figure on the dashboards is real
and links to the list it came from.
"""
from __future__ import annotations

from datetime import timedelta
from decimal import Decimal
from urllib.parse import urlencode

from django.db.models import Count, Q, Sum
from django.urls import reverse
from django.utils import timezone

from .models import Advisory, AssessmentJob, BillingRecord, CatalogueSync, Lead, ScanSchedule, Subscription


def _list_url(model, **filters) -> str:
    url = reverse(f"admin:{model._meta.app_label}_{model._meta.model_name}_changelist")
    return f"{url}?{urlencode(filters)}" if filters else url


def _money(value) -> str:
    value = Decimal(value or 0)
    return f"${value:,.0f}"


def _plural(n, word: str) -> str:
    n = n or 0
    return f"{n:,} {word}{'' if n == 1 else 's'}"


def sparkline(values, width: int = 112, height: int = 30) -> dict | None:
    """Polyline and area paths for a small trend line, or None when flat at zero."""
    points = [float(v or 0) for v in values]
    if len(points) < 2 or not any(points):
        return None
    top = max(points)
    step = width / (len(points) - 1)
    coords = [
        (round(i * step, 2), round(height - 2 - (v / top) * (height - 6), 2))
        for i, v in enumerate(points)
    ]
    line = " ".join(f"{'M' if i == 0 else 'L'}{x},{y}" for i, (x, y) in enumerate(coords))
    area = f"{line} L{coords[-1][0]},{height} L0,{height} Z"
    return {"line": line, "area": area, "width": width, "height": height, "last": coords[-1]}


def kpi(
    label: str,
    value: str,
    *,
    detail: str = "",
    delta: int | float | None = None,
    good_when: str = "up",
    series=None,
    url: str = "",
    icon: str = "ph-chart-line-up",
) -> dict:
    """One KPI tile. ``delta`` is a percent change vs the previous period."""
    tone = "flat"
    delta_text = ""
    if delta is not None:
        if delta > 0:
            tone = "good" if good_when == "up" else "bad"
            delta_text = f"+{delta}%"
        elif delta < 0:
            tone = "bad" if good_when == "up" else "good"
            delta_text = f"{delta}%"
        else:
            delta_text = "0%"
    return {
        "label": label,
        "value": value,
        "detail": detail,
        "delta": delta_text,
        "tone": tone,
        "spark": sparkline(series) if series is not None else None,
        "url": url,
        "icon": icon,
    }


def needs_attention() -> list[dict]:
    """Things staff should act on now. Only non-zero items are returned."""
    now = timezone.now()
    today = timezone.localdate()
    items: list[dict] = []

    past_due = Subscription.objects.filter(status=Subscription.Status.PAST_DUE).count()
    if past_due:
        items.append({
            "tone": "critical", "icon": "ph-warning-circle", "count": past_due,
            "title": "Past-due subscriptions",
            "detail": "Payment failed; customers may lose access. Contact them or extend the period.",
            "url": _list_url(Subscription, status__exact=Subscription.Status.PAST_DUE),
        })

    unpaid = BillingRecord.objects.filter(status=BillingRecord.Status.SENT).aggregate(n=Count("pk"), total=Sum("amount"))
    if unpaid["n"]:
        items.append({
            "tone": "high", "icon": "ph-receipt", "count": unpaid["n"],
            "title": "Unpaid invoices",
            "detail": f"{_money(unpaid['total'])} sent and awaiting payment.",
            "url": _list_url(BillingRecord, status__exact=BillingRecord.Status.SENT),
        })

    ending = Subscription.objects.filter(
        cancel_at_period_end=True,
        status=Subscription.Status.ACTIVE,
        current_period_end__lte=today + timedelta(days=14),
    ).count()
    if ending:
        items.append({
            "tone": "medium", "icon": "ph-calendar-x", "count": ending,
            "title": "Cancellations in the next 14 days",
            "detail": "Active subscriptions set to end at period close. A good moment to reach out.",
            "url": _list_url(Subscription, cancel_at_period_end__exact=1),
        })

    new_leads = Lead.objects.filter(status=Lead.Status.NEW).count()
    if new_leads:
        items.append({
            "tone": "info", "icon": "ph-envelope-simple-open", "count": new_leads,
            "title": "New leads waiting for a reply",
            "detail": "Not yet contacted.",
            "url": _list_url(Lead, status__exact=Lead.Status.NEW),
        })

    failed_jobs = AssessmentJob.objects.filter(
        status=AssessmentJob.Status.FAILED, created_at__gte=now - timedelta(hours=24)
    ).count()
    if failed_jobs:
        items.append({
            "tone": "high", "icon": "ph-x-circle", "count": failed_jobs,
            "title": "Assessments failed in the last 24 hours",
            "detail": "Check the error on each job; the customer saw a failure.",
            "url": _list_url(AssessmentJob, status__exact=AssessmentJob.Status.FAILED),
        })

    kev_without_check = Advisory.objects.filter(known_exploited=True).filter(Q(check_id="") | Q(check_id__isnull=True)).exclude(
        status=Advisory.Status.RETIRED
    ).count()
    if kev_without_check:
        items.append({
            "tone": "medium", "icon": "ph-fire", "count": kev_without_check,
            "title": "Known-exploited CVEs without a detection check",
            "detail": "Listed in CISA KEV; customers cannot be tested for these yet.",
            "url": _list_url(Advisory, known_exploited__exact=1),
        })

    return items


def overview_kpis(business: dict, traffic: dict, security: dict) -> list[dict]:
    monthly = business.get("monthly", [])
    return [
        kpi(
            "Monthly recurring revenue",
            _money(business.get("mrr")),
            detail=f"{_money(business.get('arr'))} annualised, {business.get('active_subscriptions', 0)} active",
            series=[m.get("revenue") for m in monthly],
            url=_list_url(Subscription, status__exact=Subscription.Status.ACTIVE),
            icon="ph-arrows-clockwise",
        ),
        kpi(
            f"Collected, {business.get('period_days', 30)} days",
            _money(business.get("collected_period")),
            detail="Paid invoices, vs the period before",
            delta=business.get("collected_period_delta"),
            url=_list_url(BillingRecord, status__exact=BillingRecord.Status.PAID),
            icon="ph-coins",
        ),
        kpi(
            f"Assessments, {security.get('period_days', 14)} days",
            f"{security.get('runs_period', 0):,}",
            detail=_plural(security.get("findings_period", 0), "finding") + ", " + _plural(security.get("runs_24h", 0), "report") + " in 24 hours",
            series=[d.get("count") for d in security.get("activity", [])],
            url=reverse("admin:scanner_run_changelist"),
            icon="ph-shield-check",
        ),
        kpi(
            f"Visitors, {traffic.get('range_days', 14)} days",
            f"{traffic.get('unique_visitors', 0):,}",
            detail=f"{traffic.get('pageviews', 0):,} page views",
            delta=traffic.get("pageviews_delta"),
            series=[d.get("pageviews") for d in traffic.get("series", [])],
            url=reverse("admin:traffic"),
            icon="ph-users-three",
        ),
    ]


def business_kpis(business: dict) -> list[dict]:
    monthly = business.get("monthly", [])
    return [
        kpi(
            "Monthly recurring revenue",
            _money(business.get("mrr")),
            detail=f"ARPU {_money(business.get('arpu'))}",
            series=[m.get("revenue") for m in monthly],
            icon="ph-arrows-clockwise",
        ),
        kpi(
            "Annual run rate",
            _money(business.get("arr")),
            detail=f"{business.get('active_subscriptions', 0)} active, {business.get('trialing', 0)} trialing",
            icon="ph-trend-up",
        ),
        kpi(
            f"Collected, {business.get('period_days', 30)} days",
            _money(business.get("collected_period")),
            detail=f"{_money(business.get('collected_total'))} all time",
            delta=business.get("collected_period_delta"),
            icon="ph-coins",
        ),
        kpi(
            "Open pipeline",
            _money(business.get("pipeline_value")),
            detail=f"{business.get('leads_period', 0)} new leads in {business.get('period_days', 30)} days, {business.get('win_rate', 0)}% win rate",
            delta=business.get("leads_period_delta"),
            series=[m.get("leads") for m in monthly],
            url=_list_url(Lead),
            icon="ph-funnel",
        ),
    ]


def traffic_kpis(traffic: dict) -> list[dict]:
    series = traffic.get("series", [])
    api_now = traffic.get("api_requests", 0) or 0
    api_prev = traffic.get("api_previous", 0) or 0
    api_delta = None if not api_prev else round((api_now - api_prev) / api_prev * 100)
    return [
        kpi(
            "Page views",
            f"{traffic.get('pageviews', 0):,}",
            detail=f"Last {traffic.get('range_days', 14)} days",
            delta=traffic.get("pageviews_delta"),
            series=[d.get("pageviews") for d in series],
            icon="ph-browser",
        ),
        kpi(
            "Unique visitors",
            f"{traffic.get('unique_visitors', 0):,}",
            detail=f"{traffic.get('bot_share', 0)}% bot traffic filtered",
            icon="ph-fingerprint",
        ),
        kpi(
            "API requests",
            f"{api_now:,}",
            detail=f"Average {traffic.get('avg_latency', 0)} ms, worst {traffic.get('worst_latency', 0)} ms",
            delta=api_delta,
            icon="ph-plugs-connected",
        ),
        kpi(
            "API error rate",
            f"{traffic.get('api_error_rate', 0)}%",
            detail=f"{traffic.get('server_errors', 0)} server, {traffic.get('client_errors', 0)} client errors",
            good_when="down",
            icon="ph-warning-octagon",
        ),
    ]


def hourly_heat(hourly: list[dict]) -> list[dict]:
    """24 cells with an intensity level 0-4 for the traffic heat strip."""
    top = max([h.get("count", 0) for h in hourly] or [0])
    cells = []
    for h in hourly:
        count = h.get("count", 0)
        level = 0 if not count or not top else min(4, 1 + int(3 * count / top))
        cells.append({**h, "level": level})
    return cells


def bar_rows(items, label_key: str, count_key: str = "count", url_fn=None) -> list[dict]:
    """Normalise ranked rows for the bar list: widths relative to the largest."""
    top = max([row.get(count_key, 0) or 0 for row in items] or [0])
    return [
        {
            "label": row.get(label_key) or "—",
            "count": row.get(count_key, 0) or 0,
            "percent": round((row.get(count_key, 0) or 0) / top * 100, 1) if top else 0,
            "url": url_fn(row) if url_fn else "",
        }
        for row in items
    ]


def worker_status() -> dict:
    """Background worker health: the newest catalogue sync and schedule activity.

    Schedule polls are not recorded, so the newest schedule run and the next
    active schedule due stand in for "the worker is polling".
    """
    sync = CatalogueSync.objects.order_by("-started_at").first()
    last_run = (
        ScanSchedule.objects.filter(last_run_at__isnull=False)
        .order_by("-last_run_at").values_list("last_run_at", flat=True).first()
    )
    next_due = (
        ScanSchedule.objects.filter(status=ScanSchedule.Status.ACTIVE)
        .order_by("next_run_at").values_list("next_run_at", flat=True).first()
    )
    return {
        "sync": sync,
        "sync_counts": sorted((sync.counts or {}).items()) if sync else [],
        "sync_errors": sorted((sync.errors or {}).items()) if sync and isinstance(sync.errors, dict) else [],
        "last_schedule_run": last_run,
        "next_schedule_due": next_due,
        "next_schedule_overdue": bool(next_due and next_due < timezone.now() - timedelta(minutes=10)),
        "syncs_url": _list_url(CatalogueSync),
        "schedules_url": _list_url(ScanSchedule),
    }
