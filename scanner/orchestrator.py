from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from typing import Any

from django.conf import settings

from verifier import MODULE_CATALOG, MODULE_CHECK_IDS

SEVERITY_WEIGHT = {"critical": 50, "high": 35, "medium": 20, "low": 8, "info": 1}
STATUS_WEIGHT = {"confirmed": 25, "fail": 20, "warn": 12, "unknown": 4, "pass": 0, "info": 0}
CONFIDENCE = {
    "confirmed": "high",
    "fail": "high",
    "warn": "medium",
    "unknown": "low",
}
MODULE_BY_ID = {module["id"]: module for module in MODULE_CATALOG}
OPTIONAL_CHECK_IDS = {
    "active_probes",
    "lab_chain_a",
    "session_id_injection",
    "upload_progress",
}
REQUIRED_CHECK_IDS = {
    module_id: [check_id for check_id in check_ids if check_id not in OPTIONAL_CHECK_IDS]
    for module_id, check_ids in MODULE_CHECK_IDS.items()
}


def _canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), default=str)


def _digest(value: Any) -> str:
    return hashlib.sha256(_canonical(value).encode("utf-8")).hexdigest()


def _action(check: dict[str, Any]) -> dict[str, Any]:
    status = str(check.get("status") or "unknown")
    severity = str(check.get("severity") or "info")
    module_id = str(check.get("module") or "core")
    score = SEVERITY_WEIGHT.get(severity, 1) + STATUS_WEIGHT.get(status, 0)
    evidence = check.get("evidence") or {}
    evidence_digest = _digest(
        {
            "check": check.get("id"),
            "module": module_id,
            "status": status,
            "severity": severity,
            "summary": check.get("summary"),
            "evidence": evidence,
        }
    )
    return {
        "check_id": str(check.get("id") or "unknown"),
        "title": str(check.get("title") or "Untitled check"),
        "module": module_id,
        "module_name": str(check.get("module_name") or MODULE_BY_ID.get(module_id, {}).get("name", "Core")),
        "severity": severity,
        "status": status,
        "confidence": CONFIDENCE.get(status, "low"),
        "priority_score": score,
        "priority": "P1" if score >= 65 else "P2" if score >= 40 else "P3",
        "summary": str(check.get("summary") or ""),
        "remediation": str(check.get("recommendation") or ""),
        "evidence_digest": evidence_digest,
    }


def build_orchestration(report: dict[str, Any]) -> dict[str, Any]:
    """Build a deterministic, evidence-grounded plan from a verification report.

    This is intentionally not a generative layer. It can only rank checks that
    exist, identify modules that did not run, and point to recorded evidence.
    """
    checks = [check for check in (report.get("checks") or []) if isinstance(check, dict)]
    summary = report.get("summary") or {}
    requested = [str(module) for module in (report.get("modules") or [])]
    requested_set = set(requested)
    catalog_ids = {str(module["id"]) for module in MODULE_CATALOG}
    missing_modules = [
        {
            "id": module["id"],
            "name": module["name"],
            "category": module["category"],
            "severity": module["severity"],
            "reason": "not in the requested profile",
        }
        for module in MODULE_CATALOG
        if module["id"] not in requested_set
    ]
    recorded_by_id = {
        str(check.get("id") or "unknown"): check for check in checks
    }
    requested_catalog = [module for module in requested if module in catalog_ids]
    completed_modules: set[str] = set()
    incomplete_modules: list[str] = []
    missing_required: list[dict[str, str]] = []
    completed_required = 0
    required_total = 0
    for module_id in requested_catalog:
        required = REQUIRED_CHECK_IDS.get(module_id, [])
        required_total += len(required)
        missing: list[str] = []
        for check_id in required:
            check = recorded_by_id.get(check_id)
            if check is None or check.get("status") == "unknown":
                missing.append(check_id)
            else:
                completed_required += 1
        if missing:
            incomplete_modules.append(module_id)
            for check_id in missing:
                missing_required.append(
                    {
                        "check_id": check_id,
                        "module": module_id,
                        "reason": "required check did not produce a conclusive result",
                    }
                )
        else:
            completed_modules.add(module_id)

    skipped = [
        {
            "check_id": str(check.get("id") or "unknown"),
            "title": str(check.get("title") or "Untitled check"),
            "module": str(check.get("module") or "core"),
            "reason": str(check.get("summary") or "not completed"),
        }
        for check in checks
        if check.get("status") == "unknown"
    ]
    skipped_ids = {item["check_id"] for item in skipped}
    for item in missing_required:
        if item["check_id"] in skipped_ids:
            continue
        skipped.append(
            {
                "check_id": item["check_id"],
                "title": item["check_id"].replace("_", " ").capitalize(),
                "module": item["module"],
                "reason": item["reason"],
            }
        )
        skipped_ids.add(item["check_id"])

    candidates = [
        check
        for check in checks
        if check.get("status") in {"confirmed", "fail", "warn"}
    ]
    next_actions = sorted(
        (_action(check) for check in candidates),
        key=lambda item: (-item["priority_score"], item["check_id"]),
    )[:8]

    failed_checks = [check for check in checks if check.get("status") in {"fail", "confirmed"}]
    passed_checks = [check for check in checks if check.get("status") == "pass"]
    coverage_percent = (
        round(completed_required / required_total * 100) if required_total else 0
    )
    evidence_manifest = [
        {
            "check_id": str(check.get("id") or "unknown"),
            "digest": _digest(check),
        }
        for check in sorted(checks, key=lambda item: str(item.get("id")))
    ]
    manifest_digest = _digest(evidence_manifest)

    if summary.get("risk") in {"critical", "high"}:
        decision = "Act on the highest-priority evidence before expanding scope."
    elif next_actions:
        decision = "Review the ranked actions and confirm remediation ownership."
    elif skipped:
        decision = "Resolve skipped checks before treating the assessment as complete."
    else:
        decision = "The requested checks completed without an actionable finding."

    stages = [
        {
            "id": "authorize",
            "label": "Authorized scope",
            "state": "complete" if report.get("authorized") else "attention",
            "detail": "Authorization attestation recorded."
            if report.get("authorized")
            else "Authorization attestation is missing.",
        },
        {
            "id": "collect",
            "label": "Collect evidence",
            "state": "complete" if checks and not skipped else "attention",
            "detail": f"{len(checks)} checks recorded across {len(requested)} requested modules."
            if checks
            else "No checks were recorded.",
        },
        {
            "id": "prioritize",
            "label": "Rank actions",
            "state": "complete" if next_actions or not failed_checks else "attention",
            "detail": f"{len(next_actions)} ranked action(s) with evidence digests.",
        },
        {
            "id": "review",
            "label": "Human review",
            "state": "pending",
            "detail": "Operator or customer must validate evidence and authorize remediation.",
        },
    ]

    return {
        "version": settings.ORCHESTRATOR_VERSION,
        "mode": "deterministic_grounded",
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "summary": {
            "decision": decision,
            "risk": str(summary.get("risk") or "unknown"),
            "checks": len(checks),
            "failed": len(failed_checks),
            "passed": len(passed_checks),
            "ranked_actions": len(next_actions),
        },
        "coverage": {
            "requested_modules": sorted(requested),
            "completed_modules": sorted(completed_modules),
            "incomplete_modules": sorted(incomplete_modules),
            "catalog_modules": sorted(catalog_ids),
            "required_checks": required_total,
            "completed_checks": completed_required,
            "percent": coverage_percent,
            "missing_modules": missing_modules,
            "missing_checks": missing_required,
        },
        "stages": stages,
        "next_actions": next_actions,
        "skipped_checks": skipped,
        "limitations": [
            "Only recorded checks and their evidence are used.",
            "A clean or incomplete assessment is not a guarantee that a target is secure.",
            "No exploit payloads are generated or executed outside the isolated opt-in lab.",
            "Human review is required before remediation or external disclosure.",
        ],
        "evidence": {
            "algorithm": "sha256",
            "manifest_digest": manifest_digest,
            "checks": evidence_manifest,
        },
        "model_layer": {
            "enabled": False,
            "role": "not used for scope, findings, or decisions",
            "note": "Deterministic policy is active. A model layer may only add grounded explanations after human review.",
        },
    }
