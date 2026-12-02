from __future__ import annotations

"""Machine-readable report exports: SARIF 2.1.0, CSV, JSON.

All exporters are pure functions over a report dict + optional exception overlay,
so they never mutate stored reports.
"""

import csv
import io
import json
from typing import Any

SARIF_VERSION = "2.1.0"
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"

SEVERITY_TO_LEVEL = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "info": "none",
}

SEVERITY_TO_SCORE = {
    "critical": "9.5",
    "high": "7.5",
    "medium": "5.0",
    "low": "2.5",
    "info": "0.0",
}


def _findings(report: dict[str, Any]) -> list[dict[str, Any]]:
    checks = report.get("checks")
    if isinstance(checks, list):
        return [c for c in checks if isinstance(c, dict)]
    summary = report.get("summary") or {}
    findings = summary.get("findings")
    return [c for c in findings if isinstance(c, dict)] if isinstance(findings, list) else []


def _rule_id(check: dict[str, Any]) -> str:
    return str(check.get("id") or "unknown")


def _host(report: dict[str, Any]) -> str:
    from urllib.parse import urlsplit

    uri = _target_uri(report)
    return urlsplit(uri).hostname or uri


def _fingerprint(report: dict[str, Any], rule_id: str) -> str:
    import hashlib

    return hashlib.sha256(f"{_host(report)}|{rule_id}".encode("utf-8")).hexdigest()


def _target_uri(report: dict[str, Any]) -> str:
    meta = report.get("meta") or {}
    return str(meta.get("url") or report.get("target") or "")


def to_sarif(report: dict[str, Any], *, run_id: str = "") -> dict[str, Any]:
    """Serialize a report to SARIF 2.1.0 (GitHub code-scanning compatible)."""
    checks = _findings(report)
    target = _target_uri(report)
    rules: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for check in checks:
        rule_id = _rule_id(check)
        severity = str(check.get("severity") or "info")
        status = str(check.get("status") or "")
        if status not in {"fail", "warn", "confirmed"}:
            continue

        if rule_id not in rules:
            rules[rule_id] = {
                "id": rule_id,
                "name": str(check.get("title") or rule_id),
                "shortDescription": {"text": str(check.get("title") or rule_id)},
                "fullDescription": {"text": str(check.get("summary") or "")},
                "help": {
                    "text": str(check.get("recommendation") or ""),
                    "markdown": str(check.get("recommendation") or ""),
                },
                "helpUri": "https://vulncult.com/docs/module-reference",
                "defaultConfiguration": {
                    "level": SEVERITY_TO_LEVEL.get(severity, "note"),
                },
                "properties": {
                    "tags": [str(check.get("module") or ""), "vulncult"],
                    "security-severity": SEVERITY_TO_SCORE.get(severity, "0.0"),
                    "confidence": str(check.get("confidence") or ""),
                },
            }

        result: dict[str, Any] = {
            "ruleId": rule_id,
            "level": SEVERITY_TO_LEVEL.get(severity, "note"),
            "message": {
                "text": " ".join(
                    part
                    for part in (
                        str(check.get("summary") or check.get("title") or rule_id),
                        f"Fix: {check.get('recommendation')}" if check.get("recommendation") else "",
                    )
                    if part
                )
            },
            # Stable across scans of the same host, so code scanning tracks one alert per issue.
            "partialFingerprints": {"vulncultFinding/v1": _fingerprint(report, rule_id)},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": target},
                    }
                }
            ],
            "properties": {
                "severity": severity,
                "status": status,
                "module": str(check.get("module") or ""),
                "confidence": str(check.get("confidence") or ""),
                "impact_score": check.get("impact_score"),
            },
        }
        if isinstance(check.get("_exception"), dict):
            result["suppressions"] = [
                {
                    "kind": "external",
                    "justification": str(check["_exception"].get("reason") or "Accepted exception"),
                }
            ]
        results.append(result)

    from django.conf import settings

    sarif_run: dict[str, Any] = {
        "automationDetails": {"id": f"vulncult/{_host(report)}/"},
        "tool": {
            "driver": {
                "name": "VulnCult",
                "version": str(getattr(settings, "SERVICE_VERSION", "") or "2.0.0"),
                "semanticVersion": str(getattr(settings, "SERVICE_VERSION", "") or "2.0.0"),
                "informationUri": "https://vulncult.com",
                "rules": list(rules.values()),
            }
        },
        "results": results,
        "invocations": [
            {
                "executionSuccessful": True,
                "startTimeUtc": str(report.get("created_at") or ""),
                "endTimeUtc": str(report.get("finished_at") or ""),
                "properties": {"run_id": run_id or str(report.get("id") or "")},
            }
        ],
    }
    return {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [sarif_run],
    }


STATUS_LABEL = {
    "fail": "Failed",
    "confirmed": "Confirmed",
    "warn": "Warning",
    "pass": "Passed",
    "info": "Info",
    "unknown": "Not assessed",
}
SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
ACTIONABLE = {"fail", "warn", "confirmed"}


def _cell(value: Any) -> str:
    """Neutralise spreadsheet formulas: scan text can come from the target site."""
    text = "" if value is None else str(value)
    text = text.replace("\r", " ").replace("\n", " ")
    if text[:1] in ("=", "+", "-", "@", "\t"):
        return "'" + text
    return text


def _evidence_text(evidence: Any, limit: int = 300) -> str:
    if not isinstance(evidence, dict):
        return ""
    parts = []
    for key, value in evidence.items():
        if value in (None, "", [], {}):
            continue
        if isinstance(value, (list, tuple)):
            value = ", ".join(str(v) for v in list(value)[:6]) + (" …" if len(value) > 6 else "")
        elif isinstance(value, dict):
            value = ", ".join(f"{k}={v}" for k, v in list(value.items())[:6])
        parts.append(f"{key}: {value}")
    text = "; ".join(parts)
    return text if len(text) <= limit else text[: limit - 1] + "…"


def to_csv(report: dict[str, Any]) -> str:
    """One row per check, open issues first, for spreadsheets and GRC tools.

    UTF-8 with a byte-order mark so Excel shows non-ASCII text correctly.
    """
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\r\n")
    # The first 13 columns and their order are a stable contract for importers; new ones go at the end.
    writer.writerow(
        [
            "run_id",
            "target",
            "check_id",
            "title",
            "module",
            "module_name",
            "severity",
            "status",
            "confidence",
            "impact_score",
            "summary",
            "recommendation",
            "exception_applied",
            "result",
            "evidence",
            "exception_reason",
            "host",
            "scanned_at",
        ]
    )
    run_id = str(report.get("id") or "")
    target = _target_uri(report)
    host = _host(report)
    scanned = str(report.get("created_at") or "")
    checks = sorted(
        _findings(report),
        key=lambda c: (
            0 if c.get("status") in ACTIONABLE and not isinstance(c.get("_exception"), dict) else 1,
            SEVERITY_RANK.get(str(c.get("severity") or "info"), 5),
            str(c.get("title") or ""),
        ),
    )
    for check in checks:
        exception = check.get("_exception")
        writer.writerow(
            [
                _cell(run_id),
                _cell(target),
                _cell(_rule_id(check)),
                _cell(check.get("title")),
                _cell(check.get("module")),
                _cell(check.get("module_name")),
                _cell(check.get("severity")),
                _cell(check.get("status")),
                _cell(check.get("confidence")),
                "" if check.get("impact_score") is None else check.get("impact_score"),
                _cell(check.get("summary")),
                _cell(check.get("recommendation")),
                "yes" if isinstance(exception, dict) else "no",
                _cell(STATUS_LABEL.get(str(check.get("status") or ""), check.get("status"))),
                _cell(_evidence_text(check.get("evidence"))),
                _cell(exception.get("reason")) if isinstance(exception, dict) else "",
                _cell(host),
                _cell(scanned),
            ]
        )
    return "\ufeff" + buffer.getvalue()


def to_json(report: dict[str, Any], *, ledger: dict[str, Any] | None = None, exceptions_applied: int = 0) -> str:
    """The full report plus an ``_export`` block: when, score, exceptions and ledger receipt.

    Report fields are unchanged, so existing consumers keep working.
    """
    from datetime import datetime, timezone as dt_timezone

    from scanner.report_pdf import grade_for, posture_score

    open_findings = [
        c for c in _findings(report) if c.get("status") in ACTIONABLE and not isinstance(c.get("_exception"), dict)
    ]
    score = posture_score(open_findings)
    document = dict(report)
    document.pop("_effective", None)
    document["_export"] = {
        "format": "vulncult-report/v1",
        "exported_at": datetime.now(dt_timezone.utc).isoformat(timespec="seconds"),
        "posture": {"score": score, "grade": grade_for(score)},
        "open_findings": len(open_findings),
        "exceptions_applied": exceptions_applied,
        "ledger_receipt": ledger,
        "note": (
            "Checks marked _exception are accepted risks. The ledger receipt fingerprints the report as first stored; "
            "download the signed report from the report page to compare byte for byte."
        ),
    }
    return json.dumps(document, indent=2, sort_keys=True, default=str, ensure_ascii=False)
