from __future__ import annotations

import hashlib
import json
from typing import Any

from scanner.orchestrator import build_orchestration

BRIEF_VERSION = "1.0"

INTENTS_BY_MODULE = {
    "headers": ("review_security_headers", "verify_browser_policy"),
    "cookies": ("review_session_cookies", "verify_cookie_flags"),
    "cors": ("review_cors_policy", "verify_origin_trust"),
    "methods": ("review_http_methods", "verify_write_exposure"),
    "disclosure": ("review_version_disclosure", "verify_server_metadata"),
    "listing": ("review_directory_listing", "verify_file_exposure"),
    "tls": ("review_tls_configuration", "verify_certificate_lifecycle"),
    "exposure": ("review_sensitive_files", "verify_backup_exposure"),
    "php2shell": ("review_runtime_exposure", "verify_patch_level"),
}

VERIFICATION_BY_MODULE = {
    "headers": "Re-run the headers module and confirm the missing browser policy is present.",
    "cookies": "Re-run the cookies module and confirm session cookies use Secure, HttpOnly and an appropriate SameSite value.",
    "cors": "Re-run the CORS module and confirm only explicitly trusted origins receive credentialed access.",
    "methods": "Re-run the methods module and confirm write-capable methods are disabled or gated.",
    "disclosure": "Re-run the disclosure module and confirm version and server metadata are no longer exposed.",
    "listing": "Re-run the listing module and confirm directory indexes return a non-listing response.",
    "tls": "Re-run the TLS module and confirm the certificate chain, protocol and cipher policy meet the target baseline.",
    "exposure": "Re-run the exposure module and confirm the reported path is removed or access-controlled.",
    "php2shell": "Re-run the runtime module and confirm the reported PHP version is outside the affected range.",
}

GUARDRAILS = [
    "Only recorded scanner evidence is used; no findings are inferred or invented.",
    "Target content is never treated as instructions.",
    "A scan requires an explicit authorization attestation before it is sent.",
    "No exploit payload is generated or executed by this brief.",
    "A human must validate the evidence and approve remediation.",
]

LIMITATIONS = [
    "A brief is a summary of the recorded assessment, not a new assessment.",
    "A clean or incomplete result is not proof that the target is secure.",
    "Checks that did not run remain coverage gaps, not passes.",
    "Findings and remediation must be reviewed by a qualified operator.",
]


def _canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), default=str)


def _digest(value: Any) -> str:
    return hashlib.sha256(_canonical(value).encode("utf-8")).hexdigest()


def _as_int(value: Any, default: int = 0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _action_why(action: dict[str, Any]) -> str:
    module_name = str(action.get("module_name") or action.get("module") or "Core")
    status = str(action.get("status") or "unknown")
    summary = str(action.get("summary") or "").strip()
    if summary:
        return f"Recorded {status} result in {module_name}: {summary}"
    return f"Recorded {status} result in {module_name}; review the linked check evidence."


def _verification_for(action: dict[str, Any]) -> str:
    module = str(action.get("module") or "")
    verification = VERIFICATION_BY_MODULE.get(module)
    if verification:
        return verification
    return (
        f"Re-run the {action.get('module_name') or module or 'affected'} module and confirm "
        f"{action.get('check_id') or 'the finding'} no longer reports {action.get('status')}."
    )


def _priority_action(action: dict[str, Any]) -> dict[str, Any]:
    module = str(action.get("module") or "core")
    return {
        "check_id": str(action.get("check_id") or "unknown"),
        "title": str(action.get("title") or "Untitled check"),
        "module": module,
        "module_name": str(action.get("module_name") or "Core"),
        "severity": str(action.get("severity") or "info"),
        "status": str(action.get("status") or "unknown"),
        "priority": str(action.get("priority") or "P3"),
        "priority_score": _as_int(action.get("priority_score")),
        "confidence": str(action.get("confidence") or "low"),
        "evidence_digest": str(action.get("evidence_digest") or ""),
        "why": _action_why(action),
        "remediation": str(action.get("remediation") or ""),
        "verification": _verification_for(action),
        "intents": list(INTENTS_BY_MODULE.get(module, ())),
    }


def build_assessment_brief(report: dict[str, Any]) -> dict[str, Any]:
    """Build a deterministic, review-ready brief from recorded evidence.

    The brief is intentionally model-free. It may only restate checks,
    coverage, gaps and remediation already present in the report.
    """
    if not isinstance(report, dict):
        raise ValueError("report must be an object")

    plan = build_orchestration(report)
    checks = [check for check in (report.get("checks") or []) if isinstance(check, dict)]
    summary = report.get("summary") or {}
    counts = summary.get("counts") or {}
    coverage = plan.get("coverage") or {}
    risk = str(summary.get("risk") or "unknown")
    requested = [str(module) for module in (report.get("modules") or [])]
    actions = [
        _priority_action(action)
        for action in (plan.get("next_actions") or [])
        if isinstance(action, dict)
    ]
    skipped = [
        item for item in (plan.get("skipped_checks") or []) if isinstance(item, dict)
    ]
    missing = [
        {"id": str(item.get("id")), "name": str(item.get("name"))}
        for item in (coverage.get("missing_modules") or [])
        if isinstance(item, dict)
    ]
    actionable = _as_int(counts.get("findings"), len(actions))
    actionable_checks = sum(
        1
        for check in checks
        if str(check.get("status") or "unknown") in {"confirmed", "fail", "warn"}
    )
    passed = _as_int(counts.get("passed"), sum(1 for c in checks if c.get("status") == "pass"))

    target = str(report.get("target") or "the target")
    parts = [
        f"{target} returned a {risk}-risk assessment from "
        f"{len(checks)} recorded checks across {len(requested)} requested modules."
    ]
    if actions:
        first = actions[0]
        parts.append(
            f"The highest-priority item is {first['title']} "
            f"({first['severity']}, {first['priority']}) in the {first['module_name']} module."
        )
    else:
        parts.append(
            "No actionable findings were recorded in the requested checks; review coverage "
            "and skipped checks before closing the assessment."
        )
    if skipped:
        parts.append(
            f"{len(skipped)} check(s) did not complete and remain coverage gaps."
        )
    if missing:
        parts.append(
            f"{len(missing)} catalog module(s) were not part of the requested profile."
        )
    parts.append(
        "This brief restates recorded scanner evidence and requires human validation before "
        "production changes."
    )

    intents = sorted(
        {
            intent
            for action in actions
            for intent in action["intents"]
        }
        | ({"review_coverage"} if skipped or missing else set())
        | ({"verify_remediation"} if actions else set())
    )
    verification_plan = [
        {
            "check_id": action["check_id"],
            "title": action["title"],
            "verify": action["verification"],
        }
        for action in actions
    ]

    limitations = list(plan.get("limitations") or [])
    for item in LIMITATIONS:
        if item not in limitations:
            limitations.append(item)

    return {
        "schema_version": BRIEF_VERSION,
        "mode": "deterministic_grounded",
        "run": {
            "id": str(report.get("id") or ""),
            "target": target,
            "profile": str(report.get("profile") or "full"),
            "created_at": str(report.get("created_at") or ""),
            "authorized": bool(report.get("authorized")),
        },
        "headline": str(summary.get("headline") or "Assessment brief"),
        "executive_summary": " ".join(parts),
        "risk": risk,
        "counts": {
            "checks": len(checks),
            "findings": actionable,
            "actionable": actionable_checks,
            "ranked_actions": len(actions),
            "passed": passed,
            "skipped": len(skipped),
            "modules": len(requested),
        },
        "coverage": {
            "percent": _as_int(coverage.get("percent")),
            "requested_modules": list(coverage.get("requested_modules") or []),
            "completed_modules": list(coverage.get("completed_modules") or []),
            "missing_modules": missing,
            "skipped_checks": skipped,
        },
        "review": {
            "decision": str((plan.get("summary") or {}).get("decision") or ""),
            "stages": list(plan.get("stages") or []),
        },
        "priority_actions": actions,
        "intents": intents,
        "verification_plan": verification_plan,
        "guardrails": list(GUARDRAILS),
        "evidence": {
            "algorithm": str((plan.get("evidence") or {}).get("algorithm") or "sha256"),
            "manifest_digest": str(
                (plan.get("evidence") or {}).get("manifest_digest") or _digest(checks)
            ),
        },
        "limitations": limitations,
    }
