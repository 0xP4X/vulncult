from __future__ import annotations

from typing import Any

from django.conf import settings

from scanner.entitlements import current_subscription, user_entitlements
from scanner.posture import SEVERITY_ORDER, assess, is_version_match, possible_vulns
from verifier import sanitize_report

SENSITIVE_FINDING_FIELDS = {"recommendation", "evidence", "proof", "request", "response"}


def _preview_finding(finding: dict) -> dict:
    return {key: value for key, value in finding.items() if key not in SENSITIVE_FINDING_FIELDS}


def _preview_check(check: dict) -> dict:
    preview = {key: value for key, value in check.items() if key not in SENSITIVE_FINDING_FIELDS}
    preview["locked"] = True
    return preview


# Version-match evidence a free viewer may see on the single top item.
PREVIEW_VULN_EVIDENCE = {"product", "product_name", "version", "source", "confidence", "catalogue", "kev_count"}


def _number(value, cast=float, default=0):
    try:
        return cast(value or 0)
    except (TypeError, ValueError):
        return default


def _vuln_rank(check: dict) -> tuple:
    evidence = check.get("evidence") if isinstance(check.get("evidence"), dict) else {}
    cves = [c for c in evidence.get("cves") or [] if isinstance(c, dict)]
    severity = str(check.get("severity"))
    sev_rank = SEVERITY_ORDER.index(severity) if severity in SEVERITY_ORDER else len(SEVERITY_ORDER)
    kev = any(c.get("kev") for c in cves)
    epss = max((_number(c.get("epss"), float, 0.0) for c in cves), default=0.0)
    return (sev_rank, not kev, -epss)


def _preview_vuln(check: dict) -> dict:
    """The top version match for a free viewer: its first CVE only, the rest counted in `more`."""
    preview = _preview_check(check)
    evidence = check.get("evidence") if isinstance(check.get("evidence"), dict) else {}
    cves = [c for c in evidence.get("cves") or [] if isinstance(c, dict)]
    more = max(0, _number(evidence.get("more"), int, 0))
    trimmed = {key: value for key, value in evidence.items() if key in PREVIEW_VULN_EVIDENCE}
    trimmed["cves"] = cves[:1]
    trimmed["more"] = more + max(0, len(cves) - 1)
    preview["evidence"] = trimmed
    return preview


def _top_vuln(checks: list) -> dict | None:
    vulns = [item for item in checks if isinstance(item, dict) and is_version_match(item)]
    return min(vulns, key=_vuln_rank) if vulns else None


def _preview_checks(checks: list, limit: int) -> list:
    """First `limit` ordinary checks (existing preview rule) plus the single top version match."""
    ordinary = [item for item in checks if not (isinstance(item, dict) and is_version_match(item))]
    preview = [_preview_check(item) for item in ordinary[:limit]]
    top = _top_vuln(checks)
    if top is not None:
        preview.append(_preview_vuln(top))
    return preview


def _preview_findings(findings: list, checks: list, limit: int) -> list:
    """First `limit` findings, where the only version match allowed is the previewed top one."""
    top = _top_vuln(checks)
    top_id = top.get("id") if top is not None else None
    allowed = [
        item
        for item in findings
        if isinstance(item, dict) and (not is_version_match(item) or item.get("id") == top_id)
    ]
    return [_preview_finding(item) for item in allowed[:limit]]


def posture_for_report(report: dict[str, Any]) -> dict[str, Any]:
    """Posture for a stored report. A stored preview keeps only the top version match, so the
    possible-vulnerability counts recorded before redaction win over a recount."""
    posture = assess(report.get("checks") or [])
    summary = report.get("summary") if isinstance(report.get("summary"), dict) else {}
    stored = summary.get("possible_vulns")
    if isinstance(stored, dict):
        posture["possible_vulns"] = stored
    return posture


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
    # Counted before any redaction (and kept once stored), so every viewer sees the full counts.
    if not isinstance(summary.get("possible_vulns"), dict):
        summary["possible_vulns"] = possible_vulns(checks)

    if not full:
        if findings:
            summary["findings"] = _preview_findings(findings, checks, preview_findings)
        payload["summary"] = summary
        payload["checks"] = _preview_checks(checks, preview_checks)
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
        locked_checks = max(0, len(checks) - len(payload["checks"]))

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
                    summary["findings"] = _preview_findings(findings, checks, preview_findings)
                    payload["summary"] = summary
                if preview_checks > 2:
                    preview_checks = 2
                    payload["checks"] = _preview_checks(checks, preview_checks)
                    locked_checks = max(0, len(checks) - len(payload["checks"]))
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
