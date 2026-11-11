from __future__ import annotations

from typing import Any

from django.conf import settings

from scanner.entitlements import current_subscription, user_entitlements
from verifier import sanitize_report

SENSITIVE_FINDING_FIELDS = {"recommendation", "evidence", "proof", "request", "response"}


def _preview_finding(finding: dict) -> dict:
    return {key: value for key, value in finding.items() if key not in SENSITIVE_FINDING_FIELDS}


def _preview_check(check: dict) -> dict:
    preview = {key: value for key, value in check.items() if key not in SENSITIVE_FINDING_FIELDS}
    preview["locked"] = True
    return preview


def report_for_viewer(
    report: dict[str, Any], user, *, owned: bool = True
) -> dict[str, Any]:
    entitlements = user_entitlements(user)
    full = bool(entitlements["full_report"] and owned)
    payload = sanitize_report(report)
    summary = payload.get("summary") or {}
    findings = summary.get("findings") if isinstance(summary.get("findings"), list) else []
    checks = payload.get("checks") if isinstance(payload.get("checks"), list) else []
    counts = summary.get("counts") if isinstance(summary.get("counts"), dict) else {}
    preview_findings = int(getattr(settings, "FREE_PREVIEW_FINDINGS", 1))
    preview_checks = int(getattr(settings, "FREE_PREVIEW_CHECKS", 3))

    if not full:
        if findings:
            summary["findings"] = [_preview_finding(item) for item in findings[:preview_findings]]
        payload["summary"] = summary
        payload["checks"] = [_preview_check(item) for item in checks[:preview_checks]]
        payload.pop("orchestration", None)
        meta = payload.get("meta")
        if isinstance(meta, dict):
            payload["meta"] = {
                key: meta.get(key)
                for key in (
                    "url",
                    "status",
                    "content_type",
                    "php_version",
                    "sapi",
                    "body_truncated",
                )
                if key in meta
            }
        authorization = payload.get("authorization")
        if isinstance(authorization, dict):
            authorization.pop("contact", None)
            authorization.pop("attested_at", None)
            authorization.pop("reference", None)

    if full:
        locked_findings = 0
        locked_checks = 0
    else:
        locked_findings = max(
            0, int(counts.get("findings") or 0) - min(len(findings), preview_findings)
        )
        locked_checks = max(0, len(checks) - min(len(checks), preview_checks))

    # Restrict preview access for free users based on subscription tier
    if not full and user and user.is_authenticated and not entitlements.get("staff"):
        subscription = current_subscription(user)
        if subscription and subscription.plan:
            plan = subscription.plan
            # If plan is Free tier, restrict preview further
            if plan.slug == "free":
                # Free tier: Only 1 finding + 2 checks preview, and daily limits apply
                if preview_findings > 1:
                    preview_findings = 1
                    summary["findings"] = [_preview_finding(item) for item in findings[:preview_findings]]
                    payload["summary"] = summary
                if preview_checks > 2:
                    preview_checks = 2
                    payload["checks"] = [_preview_check(item) for item in checks[:preview_checks]]
            else:
                # Business/Enterprise tiers keep original preview limits
                pass
    payload["access"] = {
        "full_report": full,
        "owned": owned,
        "subscriber": bool(entitlements["subscriber"] or entitlements["staff"]),
        "plan": entitlements["plan"],
        "plan_name": entitlements["plan_name"],
        "upgrade_url": "/pricing",
        "preview": not full,
        "locked_findings": locked_findings,
        "locked_checks": locked_checks,
        "locked_evidence": not full,
        "locked_exports": not full,
        "report_export": bool(entitlements.get("report_export") and full),
        "free_scan": None if full else {
            "daily_scan_limit": int(getattr(settings, "FREE_SCAN_LIMIT", 1)),
            "preview_findings": preview_findings,
            "preview_checks": preview_checks,
            "modules": payload.get("modules") or [],
        },
    }
    return payload
