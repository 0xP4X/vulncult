from __future__ import annotations

"""False-positive / accepted-risk exception overlay over immutable run reports.

Reports (``Run.report``) are immutable audit snapshots. Exceptions are layered on
top at read/export time so historical reports never mutate and re-scans naturally
re-derive reality.
"""

from typing import Any

from scanner.models import FindingException

SEVERITY_ORDER = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}


def _hostname(value: str) -> str:
    text = (value or "").strip().lower()
    if "://" in text:
        text = text.split("://", 1)[1]
    return text.split("/", 1)[0].rsplit(":", 1)[0].strip(".")


def exception_matches(exception: FindingException, *, check_id: str, target: str) -> bool:
    if exception.check_id != check_id:
        return False
    pattern = (exception.target_pattern or "").strip().lower()
    if not pattern:
        return True
    if exception.scope == "check":
        return True
    host = _hostname(target)
    return pattern == host or host.startswith(pattern)


def active_exceptions_for(owner=None, at=None):
    qs = FindingException.objects.filter(status=FindingException.Status.ACTIVE)
    if owner is not None:
        qs = qs.filter(owner_id=getattr(owner, "pk", owner))
    return [exc for exc in qs if exc.is_effective(at)]


def apply_exceptions(
    checks: list[dict[str, Any]],
    exceptions: list[FindingException] | None = None,
    *,
    owner=None,
    target: str = "",
) -> list[dict[str, Any]]:
    """Return a copy of ``checks`` with effective statuses after exceptions.

    Never mutates the caller's dicts.
    """
    exceptions = exceptions if exceptions is not None else active_exceptions_for(owner=owner)
    # Defensive: skip exceptions that have expired or been revoked even if the
    # caller passed a raw queryset/list.
    exceptions = [exc for exc in exceptions if exc.is_effective()]
    if not exceptions:
        return list(checks)

    effective: list[dict[str, Any]] = []
    for raw in checks:
        check = dict(raw)
        check_id = str(check.get("id") or "")
        status = str(check.get("status") or "")
        for exception in exceptions:
            if status in {"pass", "info"}:
                break
            if not exception_matches(exception, check_id=check_id, target=target):
                continue
            if exception.kind == "false_positive":
                check["status"] = "pass"
                check["severity"] = "info"
            else:  # accepted_risk / remediated
                check["status"] = "info"
            check["_exception"] = {
                "id": exception.id,
                "kind": exception.kind,
                "reason": exception.reason,
                "expires_at": (
                    exception.expires_at.isoformat() if exception.expires_at else None
                ),
            }
            break
        effective.append(check)
    return effective


def summarize_effective(checks: list[dict[str, Any]]) -> dict[str, Any]:
    """Compute risk/count rollup from overlay-applied checks (mirrors verifier.summarize)."""
    vulnerable = [
        check for check in checks if str(check.get("status")) in {"fail", "confirmed"}
    ]
    vulnerable.sort(
        key=lambda check: (
            SEVERITY_ORDER.get(str(check.get("severity") or ""), 0),
            str(check.get("status") or ""),
        ),
        reverse=True,
    )
    counts = {"total": 0, "findings": 0, "affected": 0, "indicators": 0, "passed": 0, "informational": 0}
    severity_counts = {level: 0 for level in SEVERITY_ORDER}
    for check in checks:
        status = str(check.get("status") or "")
        severity = str(check.get("severity") or "info")
        counts["total"] += 1
        if status in {"fail", "confirmed"}:
            counts["affected"] += 1
            counts["findings"] += 1
            severity_counts[severity] = severity_counts.get(severity, 0) + 1
        elif status == "warn":
            counts["indicators"] += 1
        elif status == "pass":
            counts["passed"] += 1
        else:
            counts["informational"] += 1
    if vulnerable:
        top = vulnerable[0]
        risk = str(top.get("severity") or "info")
        headline = str(
            top.get("headline") or top.get("title") or top.get("summary") or "Vulnerability found"
        )
    else:
        risk = "info"
        headline = "No confirmed vulnerabilities from available signals"
    return {
        "risk": risk,
        "headline": headline,
        "counts": counts,
        "severity_counts": severity_counts,
        "exceptions_applied": sum(
            1 for check in checks if isinstance(check.get("_exception"), dict)
        ),
    }
