from __future__ import annotations

import hashlib
import json
from typing import Any

from scanner.orchestrator import build_orchestration

COMPARE_VERSION = "1.0"
SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
ACTIONABLE = {"confirmed", "fail", "warn"}
EVENT_ORDER = {
    "regressed": 0,
    "new": 1,
    "worsened": 2,
    "persisted": 3,
    "improved": 4,
    "resolved": 5,
    "removed": 6,
    "verification_gap": 7,
    "coverage_gap": 8,
    "cleared": 9,
    "status_changed": 10,
}


def _canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), default=str)


def _digest(value: Any) -> str:
    return hashlib.sha256(_canonical(value).encode("utf-8")).hexdigest()


def _target_key(report: dict[str, Any]) -> str:
    return str(report.get("target") or "").strip().lower().rstrip("/")


def _status(check: dict[str, Any] | None) -> str:
    return str((check or {}).get("status") or "unknown")


def _severity(check: dict[str, Any] | None) -> str:
    value = str((check or {}).get("severity") or "info").lower()
    return value if value in SEVERITY_RANK else "info"


def _severity_rank(check: dict[str, Any] | None) -> int:
    return SEVERITY_RANK.get(_severity(check), 0)


def _check_key(check: dict[str, Any]) -> str:
    value = check.get("id")
    if value:
        return str(value)
    return f"{check.get('module') or 'core'}:{check.get('title') or 'unknown'}"


def _snapshot(check: dict[str, Any] | None) -> dict[str, Any] | None:
    if check is None:
        return None
    return {
        "check_id": _check_key(check),
        "title": str(check.get("title") or "Untitled check"),
        "module": str(check.get("module") or "core"),
        "module_name": str(check.get("module_name") or "Core"),
        "status": _status(check),
        "severity": _severity(check),
    }


def _classify(
    base: dict[str, Any] | None,
    current: dict[str, Any] | None,
) -> str | None:
    base_status = _status(base)
    current_status = _status(current)

    if base is None:
        if current_status in ACTIONABLE:
            return "new"
        if current_status == "unknown":
            return "coverage_gap"
        return None

    if current is None:
        if base_status in ACTIONABLE:
            return "removed"
        return None

    base_actionable = base_status in ACTIONABLE
    current_actionable = current_status in ACTIONABLE

    if base_actionable and current_actionable:
        base_rank = _severity_rank(base)
        current_rank = _severity_rank(current)
        if current_rank > base_rank:
            return "worsened"
        if current_rank < base_rank:
            return "improved"
        return "persisted"

    if base_actionable:
        if current_status == "pass":
            return "resolved"
        if current_status == "unknown":
            return "verification_gap"
        if current_status == "info":
            return "status_changed"
        return "status_changed"

    if base_status == "pass":
        if current_actionable:
            return "regressed"
        if current_status == "unknown":
            return "coverage_gap"
        return None

    if current_actionable:
        return "new"
    if current_status == "pass":
        return "cleared"
    if current_status == "unknown":
        return "coverage_gap"
    return None


def _event(
    event_type: str,
    base: dict[str, Any] | None,
    current: dict[str, Any] | None,
) -> dict[str, Any]:
    reference = current or base or {}
    base_rank = _severity_rank(base)
    current_rank = _severity_rank(current)
    return {
        "type": event_type,
        "check_id": _check_key(reference),
        "title": str(reference.get("title") or "Untitled check"),
        "module": str(reference.get("module") or "core"),
        "module_name": str(reference.get("module_name") or "Core"),
        "base": _snapshot(base),
        "current": _snapshot(current),
        "risk_delta": current_rank - base_rank,
        "evidence": {
            "base_digest": _digest(base) if base is not None else None,
            "current_digest": _digest(current) if current is not None else None,
        },
    }


def _risk_direction(base_risk: str, current_risk: str) -> str:
    base_rank = SEVERITY_RANK.get(base_risk.lower(), 0)
    current_rank = SEVERITY_RANK.get(current_risk.lower(), 0)
    if current_rank > base_rank:
        return "regressed"
    if current_rank < base_rank:
        return "improved"
    return "unchanged"


def build_change_review(
    base_report: dict[str, Any],
    current_report: dict[str, Any],
) -> dict[str, Any]:
    """Compare two reports for the same target without exposing raw evidence."""
    if not isinstance(base_report, dict) or not isinstance(current_report, dict):
        raise ValueError("reports must be objects")
    if _target_key(base_report) != _target_key(current_report):
        raise ValueError("reports assess different targets")

    base_checks = {
        _check_key(check): check
        for check in (base_report.get("checks") or [])
        if isinstance(check, dict)
    }
    current_checks = {
        _check_key(check): check
        for check in (current_report.get("checks") or [])
        if isinstance(check, dict)
    }
    base_plan = build_orchestration(base_report)
    current_plan = build_orchestration(current_report)

    events = []
    for key in sorted(set(base_checks) | set(current_checks)):
        base = base_checks.get(key)
        current = current_checks.get(key)
        event_type = _classify(base, current)
        if event_type:
            events.append(_event(event_type, base, current))

    events.sort(
        key=lambda item: (
            -SEVERITY_RANK.get(
                ((item.get("current") or {}).get("severity"))
                or ((item.get("base") or {}).get("severity"))
                or "info",
                0,
            ),
            EVENT_ORDER.get(item["type"], 99),
            item["check_id"],
        )
    )

    summary = {name: 0 for name in EVENT_ORDER}
    for event in events:
        summary[event["type"]] = summary.get(event["type"], 0) + 1

    base_summary = base_report.get("summary") or {}
    current_summary = current_report.get("summary") or {}
    base_risk = str(base_summary.get("risk") or "unknown")
    current_risk = str(current_summary.get("risk") or "unknown")
    base_actionable = sum(
        1 for check in base_checks.values() if _status(check) in ACTIONABLE
    )
    current_actionable = sum(
        1 for check in current_checks.values() if _status(check) in ACTIONABLE
    )
    target = str(current_report.get("target") or base_report.get("target") or "the target")
    new_or_regressed = summary.get("new", 0) + summary.get("regressed", 0)
    resolved = summary.get("resolved", 0)

    if new_or_regressed and not resolved:
        direction = "The current assessment has more actionable exposure."
    elif resolved and not new_or_regressed:
        direction = "The current assessment has less actionable exposure."
    elif resolved and new_or_regressed:
        direction = "The current assessment has both resolved and newly actionable checks."
    else:
        direction = "The actionable exposure set is unchanged."

    return {
        "schema_version": COMPARE_VERSION,
        "mode": "deterministic_grounded",
        "base": {
            "id": str(base_report.get("id") or ""),
            "created_at": str(base_report.get("created_at") or ""),
            "risk": base_risk,
        },
        "current": {
            "id": str(current_report.get("id") or ""),
            "created_at": str(current_report.get("created_at") or ""),
            "risk": current_risk,
        },
        "target": target,
        "executive_summary": (
            f"Compared reports {base_report.get('id') or 'base'} and "
            f"{current_report.get('id') or 'current'} for {target}. "
            f"{resolved} resolved, {new_or_regressed} new or regressed, "
            f"{summary.get('persisted', 0)} persisted. {direction}"
        ),
        "risk": {
            "base": base_risk,
            "current": current_risk,
            "direction": _risk_direction(base_risk, current_risk),
        },
        "posture": {
            "base_actionable": base_actionable,
            "current_actionable": current_actionable,
            "net_change": current_actionable - base_actionable,
            "resolved": resolved,
            "new_or_regressed": new_or_regressed,
            "persisted": summary.get("persisted", 0),
        },
        "summary": summary,
        "changes": events,
        "evidence": {
            "algorithm": "sha256",
            "base_manifest_digest": str(
                (base_plan.get("evidence") or {}).get("manifest_digest") or ""
            ),
            "current_manifest_digest": str(
                (current_plan.get("evidence") or {}).get("manifest_digest") or ""
            ),
        },
        "limitations": [
            "Only checks present in both reports are compared directly.",
            "A missing check is a coverage change, not proof that it was fixed.",
            "A resolved check means the recorded condition was not observed in the current run.",
            "Human review is required before closing or reopening remediation work.",
        ],
    }
