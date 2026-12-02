from __future__ import annotations

from collections import defaultdict
from datetime import date, datetime, timedelta
from urllib.parse import urlsplit

from django.db.models import Avg, Count, Max, Q, Sum
from django.utils import timezone

from scanner.models import (
    AdminChatMessage, BillingRecord, Lead, Plan, Run, Subscription, TrafficEvent,
)
from scanner.account_insights import _hostname

# Product palette: brand blues first, then the status hues used elsewhere.
PLAN_COLORS = (
    "#35586f",
    "#5b839a",
    "#89acbd",
    "#2f7a5a",
    "#a07a22",
    "#c2652a",
    "#5b6675",
)


def _percentage(current, previous):
    if not previous:
        return 100 if current else None
    return round((current - previous) / previous * 100)


def _month_shift(month_start: date, offset: int) -> date:
    index = month_start.year * 12 + month_start.month - 1 + offset
    return date(index // 12, index % 12 + 1, 1)


def _paid_range(start, end=None):
    rows = BillingRecord.objects.filter(status=BillingRecord.Status.PAID, paid_on__gte=start)
    if end is not None:
        rows = rows.filter(paid_on__lt=end)
    return rows


def _subscription_is_current(queryset):
    return queryset.filter(
        Q(current_period_end__isnull=True) | Q(current_period_end__gte=timezone.localdate())
    )


def business_snapshot(days: int = 30) -> dict:
    today = timezone.localdate()
    now = timezone.now()
    days = max(1, min(int(days), 365))
    period_start = today - timedelta(days=days - 1)
    previous_period = period_start - timedelta(days=days)
    thirty_days_ago = today - timedelta(days=29)
    previous_thirty = thirty_days_ago - timedelta(days=30)
    seven_days_ago = today - timedelta(days=6)
    previous_seven = seven_days_ago - timedelta(days=7)
    current_month = today.replace(day=1)
    twelve_months_ago = _month_shift(current_month, -11)

    subscriptions = Subscription.objects.select_related("plan")
    active = _subscription_is_current(subscriptions.filter(status=Subscription.Status.ACTIVE))
    trialing = _subscription_is_current(subscriptions.filter(status=Subscription.Status.TRIALING))
    active_count = active.count()
    trialing_count = trialing.count()
    past_due = subscriptions.filter(status=Subscription.Status.PAST_DUE).count()
    mrr = active.aggregate(total=Sum("monthly_amount"))["total"] or 0
    arpu = round(mrr / active_count, 2) if active_count else 0
    renewals_30d = active.filter(
        current_period_end__gte=today,
        current_period_end__lte=today + timedelta(days=30),
    ).count()

    collected_30d = _paid_range(thirty_days_ago).aggregate(total=Sum("amount"))["total"] or 0
    collected_previous = (
        _paid_range(previous_thirty, thirty_days_ago).aggregate(total=Sum("amount"))["total"] or 0
    )
    collected_period = _paid_range(period_start).aggregate(total=Sum("amount"))["total"] or 0
    collected_period_previous = (
        _paid_range(previous_period, period_start).aggregate(total=Sum("amount"))["total"] or 0
    )
    collected_total = (
        BillingRecord.objects.filter(status=BillingRecord.Status.PAID).aggregate(
            total=Sum("amount")
        )["total"]
        or 0
    )
    revenue_total_12m = (
        _paid_range(twelve_months_ago).aggregate(total=Sum("amount"))["total"] or 0
    )
    open_invoice_value = (
        BillingRecord.objects.filter(status=BillingRecord.Status.SENT).aggregate(
            total=Sum("amount")
        )["total"]
        or 0
    )

    leads = Lead.objects.select_related("plan")
    lead_total = leads.count()
    new_leads = leads.filter(status=Lead.Status.NEW).count()
    open_leads = leads.exclude(status__in=[Lead.Status.WON, Lead.Status.LOST])
    open_lead_count = open_leads.count()
    pipeline_value = sum(
        (lead.estimated_value or (lead.plan.monthly_price if lead.plan else 0))
        for lead in open_leads
    )
    leads_7d = leads.filter(created_at__date__gte=seven_days_ago).count()
    leads_previous_7d = leads.filter(
        created_at__date__gte=previous_seven, created_at__date__lt=seven_days_ago
    ).count()
    leads_period = leads.filter(created_at__date__gte=period_start).count()
    leads_period_previous = leads.filter(
        created_at__date__gte=previous_period, created_at__date__lt=period_start
    ).count()
    won_leads = leads.filter(status=Lead.Status.WON).count()
    lost_leads = leads.filter(status=Lead.Status.LOST).count()
    qualified_leads = leads.filter(
        status__in=[Lead.Status.QUALIFIED, Lead.Status.PROPOSAL, Lead.Status.WON]
    ).count()
    closed = won_leads + lost_leads
    win_rate = round(won_leads / closed * 100) if closed else 0
    lead_conversion = round(won_leads / lead_total * 100) if lead_total else 0

    paid_rows = list(
        _paid_range(twelve_months_ago).values_list("paid_on", "amount")
    )
    revenue_by_month: dict[date, object] = defaultdict(lambda: 0)
    for paid_on, amount in paid_rows:
        revenue_by_month[paid_on.replace(day=1)] += amount

    lead_month_rows = list(
        leads.filter(created_at__date__gte=twelve_months_ago).values_list("created_at", flat=True)
    )
    leads_by_month: dict[date, int] = defaultdict(int)
    for created_at in lead_month_rows:
        local_day = timezone.localtime(created_at).date()
        leads_by_month[local_day.replace(day=1)] += 1

    monthly = []
    revenue_max = max((float(value) for value in revenue_by_month.values()), default=0) or 1
    lead_max = max(leads_by_month.values(), default=0) or 1
    for index in range(12):
        month_start = _month_shift(twelve_months_ago, index)
        revenue = revenue_by_month.get(month_start, 0)
        lead_count = leads_by_month.get(month_start, 0)
        height = round(max(6, float(revenue) / revenue_max * 120), 2) if revenue else 6
        lead_y = round(152 - (lead_count / lead_max) * 120, 2) if lead_count else 152
        monthly.append(
            {
                "label": month_start.strftime("%b"),
                "full_label": month_start.strftime("%B %Y"),
                "revenue": revenue,
                "leads": lead_count,
                "height": height,
                "x": 44 + index * 52,
                "y": round(152 - height, 2),
                "lead_y": lead_y,
                "show_label": True,
            }
        )

    lead_line_path = " ".join(
        f"{'M' if index == 0 else 'L'}{month['x'] + 10},{month['lead_y']}"
        for index, month in enumerate(monthly)
    )

    lead_stage_counts = {
        row["status"]: row["count"]
        for row in leads.values("status").annotate(count=Count("id"))
    }
    lead_stages = [
        {
            "key": key,
            "label": label,
            "count": lead_stage_counts.get(key, 0),
            "percent": round(lead_stage_counts.get(key, 0) / lead_total * 100, 1)
            if lead_total
            else 0,
        }
        for key, label in Lead.Status.choices
    ]

    plan_rows = []
    plan_mix = []
    radius = 46
    circumference = 2 * 3.141592653589793 * radius
    offset = 0.0
    active_by_plan = {
        row["plan_id"]: row
        for row in active.values("plan_id").annotate(
            count=Count("id"), mrr=Sum("monthly_amount")
        )
    }
    lead_by_plan = {
        row["plan_id"]: row["count"]
        for row in leads.exclude(plan__isnull=True).values("plan_id").annotate(count=Count("id"))
    }
    plans = list(Plan.objects.order_by("sort_order", "monthly_price", "name"))
    for index, plan in enumerate(plans):
        subscription_row = active_by_plan.get(plan.id, {})
        subscription_count = subscription_row.get("count", 0)
        plan_mrr = subscription_row.get("mrr") or 0
        plan_rows.append(
            {
                "id": plan.id,
                "name": plan.name,
                "price": plan.price_label,
                "subscriptions": subscription_count,
                "leads": lead_by_plan.get(plan.id, 0),
                "active": plan.is_active,
                "monthly_display": (
                    f"${plan.monthly_price:,.0f}/mo" if plan.monthly_price else "No cost"
                ),
            }
        )
        if not subscription_count:
            continue
        dash = float(subscription_count) / active_count * circumference if active_count else 0
        plan_mix.append(
            {
                "label": plan.name,
                "count": subscription_count,
                "mrr": plan_mrr,
                "percent": round(subscription_count / active_count * 100, 1)
                if active_count
                else 0,
                "color": PLAN_COLORS[index % len(PLAN_COLORS)],
                "dash": round(dash, 2),
                "gap": round(circumference - dash, 2),
                "offset": round(-offset, 2),
            }
        )
        offset += dash

    return {
        "mrr": mrr,
        "arr": mrr * 12,
        "arpu": arpu,
        "period_days": days,
        "collected_period": collected_period,
        "collected_period_delta": _percentage(collected_period, collected_period_previous),
        "leads_period": leads_period,
        "leads_period_delta": _percentage(leads_period, leads_period_previous),
        "collected_30d": collected_30d,
        "collected_delta": _percentage(collected_30d, collected_previous),
        "collected_total": collected_total,
        "revenue_total_12m": revenue_total_12m,
        "open_invoice_value": open_invoice_value,
        "pipeline_value": pipeline_value,
        "active_subscriptions": active_count,
        "trialing": trialing_count,
        "past_due": past_due,
        "renewals_30d": renewals_30d,
        "new_leads": new_leads,
        "open_leads": open_lead_count,
        "qualified_leads": qualified_leads,
        "leads_7d": leads_7d,
        "leads_delta": _percentage(leads_7d, leads_previous_7d),
        "won_leads": won_leads,
        "lost_leads": lost_leads,
        "win_rate": win_rate,
        "lead_conversion": lead_conversion,
        "lead_stages": lead_stages,
        "monthly": monthly,
        "has_monthly_activity": any(
            (month.get("revenue") or 0) or (month.get("leads") or 0) for month in monthly
        ),
        "lead_max": lead_max,
        "lead_line_path": lead_line_path,
        "plan_rows": plan_rows,
        "plan_mix": plan_mix,
        "plan_radius": radius,
        "recent_leads": list(leads.order_by("-created_at")[:6]),
        "recent_subscriptions": list(
            subscriptions.order_by("-created_at")[:6]
        ),
        "recent_invoices": list(
            BillingRecord.objects.select_related("subscription").order_by(
                "-issued_on", "-created_at"
            )[:6]
        ),
        "generated_at": now,
    }


def _status_band(status_code: int | None) -> str:
    if status_code is None:
        return "unknown"
    if status_code >= 500:
        return "error"
    if status_code >= 400:
        return "warn"
    if status_code >= 300:
        return "warn"
    return "ok"


def traffic_snapshot(days: int = 14) -> dict:
    now = timezone.now()
    range_days = max(1, min(days, 90))
    start = now - timedelta(days=range_days)
    previous_start = start - timedelta(days=range_days)
    start_day = timezone.localtime(start).date()
    previous_day = start_day - timedelta(days=range_days)

    events = TrafficEvent.objects.filter(created_at__gte=previous_start)
    current_events = events.filter(created_at__gte=start)
    previous_events = events.filter(created_at__lt=start)
    page_events = current_events.filter(kind=TrafficEvent.Kind.PAGE, is_bot=False)
    api_events = current_events.filter(kind=TrafficEvent.Kind.API)
    product_events = current_events.filter(kind=TrafficEvent.Kind.EVENT)

    pageviews = page_events.count()
    previous_pageviews = previous_events.filter(
        kind=TrafficEvent.Kind.PAGE, is_bot=False
    ).count()
    unique_visitors = (
        page_events.exclude(visitor_hash="").values("visitor_hash").distinct().count()
    )
    api_requests = api_events.count()
    api_previous = previous_events.filter(kind=TrafficEvent.Kind.API).count()
    product_event_count = product_events.count()

    duration_rows = api_events.aggregate(avg=Avg("duration_ms"), worst=Max("duration_ms"))
    avg_latency = round(duration_rows["avg"] or 0)
    worst_latency = int(duration_rows["worst"] or 0)
    server_errors = api_events.filter(status_code__gte=500).count()
    client_errors = api_events.filter(status_code__gte=400, status_code__lt=500).count()
    api_error_rate = (
        round((server_errors + client_errors) / api_requests * 100, 1) if api_requests else 0
    )
    total_traffic = current_events.count()
    bot_count = current_events.filter(is_bot=True).count()
    bot_share = round(bot_count / total_traffic * 100, 1) if total_traffic else 0

    current_daily: dict[date, int] = defaultdict(int)
    previous_daily: dict[date, int] = defaultdict(int)
    for created_at in page_events.values_list("created_at", flat=True):
        current_daily[timezone.localtime(created_at).date()] += 1
    for created_at in previous_events.filter(
        kind=TrafficEvent.Kind.PAGE, is_bot=False
    ).values_list("created_at", flat=True):
        previous_daily[timezone.localtime(created_at).date()] += 1

    series = []
    max_daily = 1
    for index in range(range_days):
        day = start_day + timedelta(days=index)
        previous_date = previous_day + timedelta(days=index)
        max_daily = max(max_daily, current_daily.get(day, 0), previous_daily.get(previous_date, 0))
    for index in range(range_days):
        day = start_day + timedelta(days=index)
        previous_date = previous_day + timedelta(days=index)
        current_count = current_daily.get(day, 0)
        previous_count = previous_daily.get(previous_date, 0)
        series.append(
            {
                "label": day.strftime("%d %b"),
                "short_label": day.strftime("%d"),
                "pageviews": current_count,
                "previous": previous_count,
                "x": round(34 + index * (576 / max(1, range_days - 1)), 2),
                "y": round(151 - current_count / max_daily * 119, 2),
                "previous_y": round(151 - previous_count / max_daily * 119, 2),
                "show_label": index % max(1, -(-range_days // 8)) == 0 or (index == range_days - 1 and index % max(1, -(-range_days // 8)) >= max(1, -(-range_days // 8)) / 2),
            }
        )

    line_path = " ".join(
        f"{'M' if index == 0 else 'L'}{point['x']},{point['y']}"
        for index, point in enumerate(series)
    )
    previous_path = " ".join(
        f"{'M' if index == 0 else 'L'}{point['x']},{point['previous_y']}"
        for index, point in enumerate(series)
    )
    area_path = ""
    if series:
        area_path = (
            f"M{series[0]['x']},151 "
            + " ".join(f"L{point['x']},{point['y']}" for point in series)
            + f" L{series[-1]['x']},151 Z"
        )

    current_hour = timezone.localtime(now).replace(minute=0, second=0, microsecond=0)
    hourly_start = current_hour - timedelta(hours=23)
    hourly_counts: dict[datetime, int] = defaultdict(int)
    for created_at in page_events.filter(created_at__gte=hourly_start).values_list(
        "created_at", flat=True
    ):
        local = timezone.localtime(created_at)
        hourly_counts[local.replace(minute=0, second=0, microsecond=0)] += 1
    hourly_max = max(hourly_counts.values(), default=0) or 1
    hourly = []
    for index in range(24):
        hour = hourly_start + timedelta(hours=index)
        count = hourly_counts.get(hour, 0)
        height = max(2, round(count / hourly_max * 60, 2))
        hourly.append(
            {
                "label": hour.strftime("%d %b %H:00"),
                "short_label": hour.strftime("%H"),
                "count": count,
                "x": round(8 + index * 24.3, 2),
                "y": round(92 - height, 2),
                "height": height,
                "show_label": index % 3 == 0,
            }
        )
    hourly_total = sum(hourly_counts.values())

    status_counts = {
        row["status_code"]: row["count"]
        for row in api_events.values("status_code").annotate(count=Count("id"))
    }
    status_rows = [
        {
            "code": code if code is not None else "—",
            "count": count,
            "percent": round(count / api_requests * 100, 1) if api_requests else 0,
            "band": _status_band(code),
        }
        for code, count in sorted(
            status_counts.items(), key=lambda item: (-item[1], item[0] or 0)
        )[:8]
    ]

    top_paths = [
        {
            "path": row["path"] or "/",
            "views": row["views"],
            "unique": row["unique"],
            "percent": round(row["views"] / pageviews * 100, 1) if pageviews else 0,
        }
        for row in page_events.values("path")
        .annotate(views=Count("id"), unique=Count("visitor_hash", distinct=True))
        .order_by("-views")[:8]
    ]

    referrers = [
        {
            "label": row["referrer_host"],
            "count": row["count"],
            "percent": round(row["count"] / pageviews * 100, 1) if pageviews else 0,
        }
        for row in page_events.exclude(referrer_host="")
        .values("referrer_host")
        .annotate(count=Count("id"))
        .order_by("-count")[:8]
    ]

    top_events = [
        {
            "name": row["event_name"] or "event",
            "count": row["count"],
            "percent": round(row["count"] / product_event_count * 100, 1)
            if product_event_count
            else 0,
        }
        for row in product_events.exclude(event_name="")
        .values("event_name")
        .annotate(count=Count("id"))
        .order_by("-count")[:8]
    ]

    funnel_start = start
    pricing_views = TrafficEvent.objects.filter(
        kind=TrafficEvent.Kind.PAGE,
        is_bot=False,
        path__startswith="/pricing",
        created_at__gte=funnel_start,
    ).count()
    cta_clicks = TrafficEvent.objects.filter(
        kind=TrafficEvent.Kind.EVENT,
        event_name__in=["cta_click", "checkout_click", "report_upgrade_click"],
        created_at__gte=funnel_start,
    ).count()
    lead_count = Lead.objects.filter(created_at__gte=funnel_start).count()
    funnel_counts = [pricing_views, cta_clicks, lead_count]
    funnel_base = pricing_views if pricing_views else max(funnel_counts)
    funnel_base = max(1, funnel_base)
    funnel_basis = "pricing views" if pricing_views else "largest captured stage"
    funnel = [
        {
            "label": "Pricing views",
            "count": pricing_views,
            "percent": round(pricing_views / funnel_base * 100, 1),
        },
        {
            "label": "Upgrade clicks",
            "count": cta_clicks,
            "percent": round(cta_clicks / funnel_base * 100, 1),
        },
        {
            "label": "Leads captured",
            "count": lead_count,
            "percent": round(lead_count / funnel_base * 100, 1),
        },
    ]

    recent_events = [
        {
            "created_at": event.created_at,
            "kind": event.kind,
            "name": event.event_name or event.path,
            "status": event.status_code,
            "duration_ms": event.duration_ms,
        }
        for event in current_events.order_by("-created_at")[:20]
    ]

    return {
        "range_days": range_days,
        "pageviews": pageviews,
        "pageviews_delta": _percentage(pageviews, previous_pageviews),
        "unique_visitors": unique_visitors,
        "api_requests": api_requests,
        "api_previous": api_previous,
        "avg_latency": avg_latency,
        "worst_latency": worst_latency,
        "api_error_rate": api_error_rate,
        "server_errors": server_errors,
        "client_errors": client_errors,
        "product_events": product_event_count,
        "bot_share": bot_share,
        "series": series,
        "line_path": line_path,
        "previous_path": previous_path,
        "area_path": area_path,
        "hourly": hourly,
        "hourly_total": hourly_total,
        "status_rows": status_rows,
        "top_paths": top_paths,
        "referrers": referrers,
        "top_events": top_events,
        "funnel": funnel,
        "funnel_basis": funnel_basis,
        "recent_events": recent_events,
    }


def activity_feed(limit: int = 10) -> list[dict]:
    items = []

    for lead in Lead.objects.select_related("plan").order_by("-created_at")[:6]:
        items.append(
            {
                "kind": "lead",
                "title": f"New lead · {lead.name}",
                "detail": " · ".join(
                    value
                    for value in [
                        lead.company or lead.email,
                        lead.plan.name if lead.plan else lead.source,
                    ]
                    if value
                ),
                "created_at": lead.created_at,
            }
        )

    for record in BillingRecord.objects.select_related("subscription").order_by(
        "-created_at"
    )[:6]:
        items.append(
            {
                "kind": "billing",
                "title": f"Billing · {record.get_status_display()}",
                "detail": f"{record.currency} {record.amount} · "
                f"{record.description or 'Billing record'}",
                "created_at": record.created_at,
            }
        )

    for run in Run.objects.order_by("-created_at")[:6]:
        items.append(
            {
                "kind": "scan",
                "title": f"Assessment · {_hostname(run.target)}",
                "detail": f"{str(run.risk or 'info').capitalize()} risk · "
                f"{int(run.findings or 0)} findings",
                "created_at": run.created_at,
            }
        )

    for message in AdminChatMessage.objects.select_related("author").order_by(
        "-created_at"
    )[:4]:
        author = message.author_name or getattr(message.author, "username", "operator")
        items.append(
            {
                "kind": "chat",
                "title": f"Chat · {author}",
                "detail": message.body[:160],
                "created_at": message.created_at,
            }
        )

    items.sort(key=lambda item: item["created_at"], reverse=True)
    return items[: max(1, limit)]