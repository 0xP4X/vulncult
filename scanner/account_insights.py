from __future__ import annotations

from collections import defaultdict
from datetime import date, datetime, timedelta
from urllib.parse import urlsplit

from django.db.models import Avg, Count, Max, Q, Sum
from django.utils import timezone

from scanner.entitlements import user_entitlements
from scanner.models import (
    AdminChatMessage,
    ApiKey,
    BillingRecord,
    Lead,
    OrganizationMembership,
    Plan,
    Run,
    Subscription,
    TrafficEvent,
)
from scanner.report_access import report_for_viewer

SEVERITIES = ("critical", "high", "medium", "low", "info")
SEVERITY_RANK = {severity: index for index, severity in enumerate(SEVERITIES)}
ACTIVE_STATUSES = {"fail", "warn", "confirmed"}
DEDUCTIONS = {"critical": 30, "high": 16, "medium": 7, "low": 2, "info": 0}


def _hostname(target: str) -> str:
    try:
        host = urlsplit(target).hostname
    except ValueError:
        host = ""
    return (host or target or "unknown").lower().strip(".")


def _severity_counts(checks: list[dict]) -> dict[str, int]:
    counts = {severity: 0 for severity in SEVERITIES}
    for check in checks:
        severity = str(check.get("severity") or "info")
        if severity in counts:
            counts[severity] += 1
    return counts


def _coverage(report: dict) -> int | None:
    orchestration = report.get("orchestration") or {}
    coverage = orchestration.get("coverage") or {}
    try:
        value = int(coverage.get("percent"))
    except (TypeError, ValueError):
        value = None
    if value is not None:
        return max(0, min(100, value))
    return None


def _posture(active_by_severity: dict[str, int], coverage_values: list[int]) -> dict:
    if not coverage_values and not any(active_by_severity.values()):
        return {"score": None, "grade": "—", "label": "No data"}
    deduction = sum(DEDUCTIONS.get(severity, 0) * count for severity, count in active_by_severity.items())
    score = max(0, min(100, round(100 - deduction)))
    if score >= 90:
        grade, label = "A", "Strong"
    elif score >= 80:
        grade, label = "B", "Good"
    elif score >= 65:
        grade, label = "C", "Needs attention"
    elif score >= 50:
        grade, label = "D", "At risk"
    else:
        grade, label = "F", "Critical"
    return {"score": score, "grade": grade, "label": label}


def _risk_distribution(latest: dict[str, dict]) -> list[dict]:
    counts = defaultdict(int)
    for item in latest.values():
        counts[str(item["risk"] or "info")] += 1
    return [
        {"severity": severity, "count": counts.get(severity, 0)}
        for severity in SEVERITIES
        if counts.get(severity, 0) or severity in {"critical", "high", "medium", "low"}
    ]


def build_account_analytics(user, days: int = 30) -> dict:
    days = max(7, min(365, days))
    now = timezone.now()
    window_start = now - timedelta(days=days)
    previous_start = window_start - timedelta(days=days)

    rows = list(
        Run.objects.filter(owner=user)
        .order_by("-created_at")
        .values(
            "id",
            "target",
            "created_at",
            "profile",
            "modules",
            "risk",
            "headline",
            "findings",
        )[:1000]
    )
    total_reports = Run.objects.filter(owner=user).count()

    latest: dict[str, dict] = {}
    for row in rows:
        host = _hostname(row["target"])
        if host in latest:
            continue
        latest[host] = row

    latest_reports = {
        run.id: report_for_viewer(run.report or {}, user)
        for run in Run.objects.filter(id__in=[row["id"] for row in latest.values()]).only("id", "report")
    }
    full_report = bool(user_entitlements(user)["full_report"])

    active_by_severity = {severity: 0 for severity in SEVERITIES}
    findings_index: dict[str, dict] = {}
    module_index: dict[str, dict] = {}
    coverage_values: list[int] = []
    targets: list[dict] = []

    for host, row in latest.items():
        report = latest_reports.get(row["id"], {})
        checks = [check for check in report.get("checks") or [] if isinstance(check, dict)]
        summary = report.get("summary") or {}
        summary_findings = [
            finding
            for finding in summary.get("findings") or []
            if isinstance(finding, dict) and str(finding.get("status") or "") in ACTIVE_STATUSES
        ]
        target_counts = _severity_counts(summary_findings)
        for severity, count in target_counts.items():
            active_by_severity[severity] += count
        coverage = _coverage(report)
        if coverage is not None:
            coverage_values.append(coverage)
        hostname = host

        for finding in summary_findings:
            check_id = str(finding.get("id") or finding.get("title") or "unknown")
            severity = str(finding.get("severity") or "info")
            entry = findings_index.get(check_id)
            if entry is None:
                entry = {
                    "check_id": check_id,
                    "title": str(finding.get("title") or check_id),
                    "module": str(finding.get("module") or ""),
                    "module_name": str(finding.get("module_name") or finding.get("module") or "Assessment"),
                    "severity": severity,
                    "status": str(finding.get("status") or ""),
                    "summary": str(finding.get("summary") or ""),
                    "recommendation": str(finding.get("recommendation") or ""),
                    "asset_count": 0,
                    "assets": [],
                    "last_seen": row["created_at"].isoformat(),
                    "run_id": row["id"],
                }
                findings_index[check_id] = entry
            entry["assets"].append(hostname)
            entry["asset_count"] = len(entry["assets"])
            if row["created_at"].isoformat() >= entry["last_seen"]:
                entry["last_seen"] = row["created_at"].isoformat()
                entry["run_id"] = row["id"]
                entry["status"] = str(finding.get("status") or "")
                entry["summary"] = str(finding.get("summary") or "")
                entry["recommendation"] = str(finding.get("recommendation") or "")
            if SEVERITY_RANK.get(severity, 99) < SEVERITY_RANK.get(entry["severity"], 99):
                entry["severity"] = severity

        for check in checks:
            module = str(check.get("module") or "")
            if not module or module == "core":
                continue
            entry = module_index.setdefault(
                module,
                {
                    "module": module,
                    "module_name": str(check.get("module_name") or module),
                    "checks": 0,
                    "passed": 0,
                    "findings": 0,
                    "assets": set(),
                    "severity": "info",
                },
            )
            entry["checks"] += 1
            entry["assets"].add(hostname)
            status = str(check.get("status") or "")
            severity = str(check.get("severity") or "info")
            if status == "pass":
                entry["passed"] += 1
            if status in ACTIVE_STATUSES:
                entry["findings"] += 1
                if SEVERITY_RANK.get(severity, 99) < SEVERITY_RANK.get(entry["severity"], 99):
                    entry["severity"] = severity

        targets.append(
            {
                "host": host,
                "target": row["target"],
                "last_scan": row["created_at"].isoformat(),
                "risk": row["risk"],
                "headline": row["headline"],
                "findings": sum(target_counts.values()),
                "severity_counts": target_counts,
                "scans": sum(1 for item in rows if _hostname(item["target"]) == host),
                "profile": row["profile"],
                "modules": row["modules"] or [],
                "module_count": len(row["modules"] or []),
                "coverage": coverage,
                "run_id": row["id"],
            }
        )

    targets.sort(key=lambda item: item["last_scan"], reverse=True)
    findings = sorted(
        findings_index.values(),
        key=lambda item: (
            SEVERITY_RANK.get(item["severity"], 99),
            -item["asset_count"],
            item["last_seen"],
        ),
    )
    modules = []
    for item in module_index.values():
        denominator = item["checks"]
        modules.append(
            {
                "module": item["module"],
                "module_name": item["module_name"],
                "checks": item["checks"],
                "passed": item["passed"],
                "findings": item["findings"],
                "assets": len(item["assets"]),
                "pass_rate": round(item["passed"] / denominator * 100) if denominator else 0,
                "severity": item["severity"],
            }
        )
    modules.sort(key=lambda item: (SEVERITY_RANK.get(item["severity"], 99), -item["findings"]))

    day_counts = {
        (window_start.date() + timedelta(days=offset)): {"scans": 0, "findings": 0}
        for offset in range(days + 1)
    }
    scans_in_period = 0
    findings_in_period = 0
    previous_scans = 0
    previous_findings = 0
    for row in rows:
        created = timezone.localtime(row["created_at"])
        findings_count = int(row["findings"] or 0)
        if row["created_at"] >= window_start:
            scans_in_period += 1
            findings_in_period += findings_count
            bucket = day_counts.get(created.date())
            if bucket is not None:
                bucket["scans"] += 1
                bucket["findings"] += findings_count
        elif previous_start <= row["created_at"] < window_start:
            previous_scans += 1
            previous_findings += findings_count

    activity: list[dict] = []
    for row in rows[:8]:
        activity.append(
            {
                "id": f"run:{row['id']}",
                "type": "scan",
                "title": f"Assessment completed · {_hostname(row['target'])}",
                "detail": f"{str(row['risk'] or 'info').capitalize()} risk · {int(row['findings'] or 0)} findings",
                "at": row["created_at"].isoformat(),
                "href": f"/runs/{row['id']}",
            }
        )
    org_ids = OrganizationMembership.objects.filter(
        user=user, status=OrganizationMembership.Status.ACTIVE
    ).values_list("organization_id", flat=True)
    for record in (
        BillingRecord.objects.filter(subscription__organization_id__in=org_ids)
        .select_related("subscription", "subscription__organization")
        .order_by("-created_at")[:5]
    ):
        activity.append(
            {
                "id": f"billing:{record.id}",
                "type": "billing",
                "title": record.description or "Billing record",
                "detail": f"{record.currency} {record.amount} · {record.status}",
                "at": record.created_at.isoformat(),
                "href": "/account/billing",
            }
        )
    for key in ApiKey.objects.filter(user=user).order_by("-created_at")[:5]:
        activity.append(
            {
                "id": f"key:{key.id}",
                "type": "api_key",
                "title": f"API key created · {key.name}",
                "detail": key.prefix,
                "at": key.created_at.isoformat(),
                "href": "/account/api",
            }
        )
    activity.sort(key=lambda item: item["at"], reverse=True)
    activity = activity[:12]

    api_requests = 0
    active_keys = 0
    for key in ApiKey.objects.filter(user=user):
        if key.is_usable:
            active_keys += 1
            api_requests += key.usage_this_month()

    coverage_average = round(sum(coverage_values) / len(coverage_values)) if coverage_values else None
    posture = _posture(active_by_severity, coverage_values)

    return {
        "generated_at": now.isoformat(),
        "period_days": days,
        "summary": {
            "reports_total": total_reports,
            "targets_total": len(latest),
            "findings_active": sum(active_by_severity.values()),
            "checks_total": sum(item["checks"] for item in modules),
            "coverage_percent": coverage_average,
            "scans_in_period": scans_in_period,
            "findings_in_period": findings_in_period,
            "latest_scan_at": rows[0]["created_at"].isoformat() if rows else None,
            "api_requests": api_requests,
            "active_keys": active_keys,
            "history_truncated": total_reports > len(rows),
        },
        "preview": not full_report,
        "posture": posture,
        "severity_counts": active_by_severity,
        "risk_distribution": _risk_distribution(latest),
        "trend": [
            {"date": day.isoformat(), "scans": counts["scans"], "findings": counts["findings"]}
            for day, counts in day_counts.items()
        ],
        "comparison": {
            "scans_previous": previous_scans,
            "findings_previous": previous_findings,
        },
        "findings": findings[:200],
        "targets": targets,
        "modules": modules,
        "activity": activity,
    }
