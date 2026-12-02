"""Display helpers for admin list pages: badges, relative times, hosts, links.

Each factory returns a callable suitable for ``list_display``. Colours come
from the admin stylesheet (``.vc-badge--*``), so they follow light/dark.
"""
from __future__ import annotations

from urllib.parse import urlparse

from django.conf import settings
from django.contrib import admin
from django.utils import timezone
from django.utils.html import format_html
from django.utils.timesince import timesince

SEVERITY_TONE = {
    "critical": "critical",
    "high": "high",
    "medium": "medium",
    "low": "low",
    "info": "neutral",
    "unknown": "neutral",
}

STATUS_TONE = {
    # positive
    "active": "ok", "paid": "ok", "pass": "ok", "succeeded": "ok", "won": "ok", "qualified": "ok",
    "complete": "ok", "completed": "ok", "delivered": "ok", "lab_verified": "ok", "check_ready": "info",
    # in progress / attention
    "queued": "info", "running": "info", "pending": "medium", "trialing": "info", "contacted": "info",
    "warn": "medium", "past_due": "high", "paused": "neutral", "reviewed": "info", "new": "info",
    "imported": "neutral", "open": "medium", "draft": "neutral",
    # negative / ended
    "fail": "critical", "failed": "critical", "confirmed": "critical", "canceled": "neutral",
    "cancelled": "neutral", "lost": "neutral", "revoked": "neutral", "expired": "neutral",
    "retired": "neutral", "void": "neutral", "unknown": "neutral", "info": "neutral",
}


def badge(value, tone: str = "neutral"):
    if value in (None, ""):
        return format_html('<span class="vc-muted">—</span>')
    label = str(value).replace("_", " ")
    return format_html('<span class="vc-badge vc-badge--{}">{}</span>', tone, label[:1].upper() + label[1:])


def severity_column(field: str = "severity", description: str = "Severity"):
    @admin.display(description=description, ordering=field)
    def column(obj):
        value = getattr(obj, field, None)
        return badge(value, SEVERITY_TONE.get(str(value).lower(), "neutral"))

    return column


def status_column(field: str = "status", description: str = "Status"):
    @admin.display(description=description, ordering=field)
    def column(obj):
        value = getattr(obj, field, None)
        if hasattr(obj, f"get_{field}_display"):
            label = getattr(obj, f"get_{field}_display")()
        else:
            label = value
        return badge(label, STATUS_TONE.get(str(value).lower(), "neutral"))

    return column


def when_column(field: str = "created_at", description: str = "When"):
    @admin.display(description=description, ordering=field)
    def column(obj):
        value = getattr(obj, field, None)
        if not value:
            return format_html('<span class="vc-muted">—</span>')
        if not hasattr(value, "tzinfo"):
            return value
        now = timezone.now()
        future = value > now
        span = timesince(now, value) if future else timesince(value, now)
        span = span.split(",")[0]
        text = f"in {span}" if future else f"{span} ago"
        return format_html(
            '<time datetime="{}" title="{}">{}</time>',
            value.isoformat(),
            timezone.localtime(value).strftime("%d %b %Y, %H:%M %Z"),
            text,
        )

    return column


def host_column(field: str = "target", description: str = "Target"):
    @admin.display(description=description, ordering=field)
    def column(obj):
        value = getattr(obj, field, "") or ""
        host = urlparse(value).hostname or value
        return format_html('<span class="vc-mono" title="{}">{}</span>', value, host)

    return column


def report_link(obj):
    base = getattr(settings, "SITE_URL", "").rstrip("/")
    return format_html(
        '<a class="vc-row-link" href="{}/runs/{}" target="_blank" rel="noreferrer">Open report</a>',
        base,
        obj.pk,
    )


report_link.short_description = "Report"


def progress_column(field: str = "progress", description: str = "Progress"):
    @admin.display(description=description, ordering=field)
    def column(obj):
        try:
            value = max(0, min(100, int(getattr(obj, field, 0) or 0)))
        except (TypeError, ValueError):
            value = 0
        return format_html(
            '<span class="vc-meter" title="{}%"><span style="width:{}%"></span></span> <span class="vc-muted">{}%</span>',
            value,
            value,
            value,
        )

    return column
