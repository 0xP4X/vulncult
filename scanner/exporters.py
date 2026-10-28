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
            "message": {"text": str(check.get("summary") or check.get("title") or rule_id)},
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

    sarif_run: dict[str, Any] = {
        "tool": {
            "driver": {
                "name": "VulnCult",
                "version": str(report.get("report_version") or "2026.10"),
                "informationUri": "https://vulncult.com",
                "rules": list(rules.values()),
            }
        },
        "results": results,
        "invocations": [
            {
                "executionSuccessful": True,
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


def to_csv(report: dict[str, Any]) -> str:
    """Flatten findings to CSV for spreadsheet/GRC import. Stable column order."""
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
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
        ]
    )
    run_id = str(report.get("id") or "")
    target = _target_uri(report)
    for check in _findings(report):
        exception = check.get("_exception")
        writer.writerow(
            [
                run_id,
                target,
                _rule_id(check),
                str(check.get("title") or ""),
                str(check.get("module") or ""),
                str(check.get("module_name") or ""),
                str(check.get("severity") or ""),
                str(check.get("status") or ""),
                str(check.get("confidence") or ""),
                "" if check.get("impact_score") is None else check.get("impact_score"),
                str(check.get("summary") or ""),
                str(check.get("recommendation") or ""),
                "yes" if isinstance(exception, dict) else "no",
            ]
        )
    return buffer.getvalue()


def to_json(report: dict[str, Any]) -> str:
    return json.dumps(report, indent=2, sort_keys=True, default=str)
