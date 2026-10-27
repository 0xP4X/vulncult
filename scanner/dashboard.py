from __future__ import annotations

from datetime import timedelta
from math import pi

from django.db.models import Count, Sum
from django.db.models.functions import TruncDate
from django.utils import timezone

from .models import AdminChatMessage, Advisory, Run

SEVERITY_COLORS = {
    "critical": "#dc2626",
    "high": "#ea580c",
    "medium": "#d97706",
    "low": "#0284c7",
    "info": "#64748b",
    "unknown": "#94a3b8",
}

SEVERITY_ORDER = ["critical", "high", "medium", "low", "info", "unknown"]


def dashboard_context() -> dict:
    now = timezone.now()
    activity_start = (now - timedelta(days=13)).date()
    seven_days_ago = now - timedelta(days=7)

    total_runs = Run.objects.count()
    runs_7d = Run.objects.filter(created_at__gte=seven_days_ago).count()
    runs_24h = Run.objects.filter(created_at__gte=now - timedelta(days=1)).count()
    findings_total = Run.objects.aggregate(total=Sum("findings"))["total"] or 0
    findings_7d = (
        Run.objects.filter(created_at__gte=seven_days_ago).aggregate(total=Sum("findings"))["total"]
        or 0
    )
    critical_runs = Run.objects.filter(risk="critical").count()

    advisory_total = Advisory.objects.count()
    known_exploited = Advisory.objects.filter(known_exploited=True).count()
    with_checks = Advisory.objects.exclude(check_id="").count()
    lab_verified = Advisory.objects.filter(status=Advisory.Status.LAB_VERIFIED).count()
    critical_advisories = Advisory.objects.filter(severity="critical").count()

    severity_rows = {
        row["severity"]: row["count"]
        for row in Advisory.objects.values("severity").annotate(count=Count("cve_id"))
    }
    severity_total = sum(severity_rows.values())
    radius = 46
    circumference = 2 * pi * radius
    severity_segments = []
    offset = 0.0
    for severity in SEVERITY_ORDER:
        count = severity_rows.get(severity, 0)
        if not count:
            continue
        dash = count / severity_total * circumference if severity_total else 0
        severity_segments.append(
            {
                "key": severity,
                "label": severity.title(),
                "count": count,
                "percent": round(count / severity_total * 100, 1) if severity_total else 0,
                "color": SEVERITY_COLORS[severity],
                "dash": round(dash, 2),
                "gap": round(circumference - dash, 2),
                "offset": round(-offset, 2),
            }
        )
        offset += dash

    activity_rows = {
        row["day"]: row["count"]
        for row in Run.objects.filter(created_at__date__gte=activity_start)
        .annotate(day=TruncDate("created_at"))
        .values("day")
        .annotate(count=Count("id"))
    }
    activity = []
    max_activity = max(activity_rows.values(), default=0) or 1
    for index in range(14):
        day = activity_start + timedelta(days=index)
        count = activity_rows.get(day, 0)
        height = 8 + (count / max_activity) * 86 if count else 6
        activity.append(
            {
                "label": day.strftime("%d %b"),
                "short_label": day.strftime("%d"),
                "count": count,
                "x": 18 + index * 38,
                "y": round(126 - height, 2),
                "height": round(height, 2),
                "show_label": index % 2 == 0 or index == 13,
            }
        )

    status_rows = {
        row["status"]: row["count"]
        for row in Advisory.objects.values("status").annotate(count=Count("cve_id"))
    }
    status_labels = dict(Advisory.Status.choices)
    workflow = []
    for key, label in Advisory.Status.choices:
        count = status_rows.get(key, 0)
        workflow.append(
            {
                "key": key,
                "label": label,
                "count": count,
                "percent": round(count / advisory_total * 100, 1) if advisory_total else 0,
            }
        )

    source_rows = list(
        Advisory.objects.values("source").annotate(count=Count("cve_id")).order_by("-count")[:5]
    )

    risk_rows = {
        row["risk"]: row["count"]
        for row in Run.objects.values("risk").annotate(count=Count("id"))
    }
    risk_max = max(risk_rows.values(), default=1) or 1
    assessment_risk = [
        {
            "key": severity,
            "label": severity.title(),
            "count": risk_rows.get(severity, 0),
            "percent": round(risk_rows.get(severity, 0) / risk_max * 100, 1),
        }
        for severity in SEVERITY_ORDER
        if risk_rows.get(severity, 0)
    ]

    chat_messages = list(
        AdminChatMessage.objects.select_related("author").order_by("-created_at")[:5]
    )[::-1]
    latest_chat = AdminChatMessage.objects.select_related("author").first()

    return {
        "dashboard": {
            "generated_at": now,
            "total_runs": total_runs,
            "runs_7d": runs_7d,
            "runs_24h": runs_24h,
            "findings_total": findings_total,
            "findings_7d": findings_7d,
            "critical_runs": critical_runs,
            "advisory_total": advisory_total,
            "known_exploited": known_exploited,
            "with_checks": with_checks,
            "lab_verified": lab_verified,
            "critical_advisories": critical_advisories,
            "coverage_percent": round(with_checks / advisory_total * 100, 1) if advisory_total else 0,
            "severity_segments": severity_segments,
            "severity_total": severity_total,
            "radius": radius,
            "circumference": round(circumference, 2),
            "activity": activity,
            "activity_total": sum(item["count"] for item in activity),
            "workflow": workflow,
            "source_rows": [
                {"source": row["source"] or "unknown", "count": row["count"]}
                for row in source_rows
            ],
            "assessment_risk": assessment_risk,
            "recent_runs": Run.objects.all()[:6],
            "recent_advisories": Advisory.objects.all()[:6],
            "chat_messages": chat_messages,
            "latest_chat": latest_chat,
        }
    }
