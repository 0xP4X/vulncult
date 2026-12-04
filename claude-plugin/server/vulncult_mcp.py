from __future__ import annotations

import json
import os
import re
from contextvars import ContextVar
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urlparse
from urllib.request import Request, urlopen

from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError

DEFAULT_API_URL = "http://127.0.0.1:8099"
PROFILES = {
    "full", "free", "web", "transport", "exposure", "email", "edge", "infrastructure",
    "php", "network", "ai_code", "active", "comprehensive",
}
MAX_PAGE = 50
REQUEST_API_URL: ContextVar[str] = ContextVar("vulncult_request_api_url", default="")
REQUEST_API_KEY: ContextVar[str] = ContextVar("vulncult_request_api_key", default="")


class VulnCultError(ToolError):
    pass


class VulnCultApiError(VulnCultError):
    def __init__(self, message: str, status: int = 0) -> None:
        super().__init__(message)
        self.status = status


def _api_url() -> str:
    value = (
        REQUEST_API_URL.get() or os.environ.get("VULNCULT_API_URL", DEFAULT_API_URL)
    ).strip().rstrip("/")
    parsed = urlparse(value)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise VulnCultError("VULNCULT_API_URL must be an absolute http or https URL")
    return value


def _api_key() -> str:
    value = (REQUEST_API_KEY.get() or os.environ.get("VULNCULT_API_KEY", "")).strip()
    if not value:
        raise VulnCultError(
            "No VulnCult API key is configured for this MCP request."
        )
    return value


def _request(
    method: str,
    path: str,
    *,
    payload: dict[str, Any] | None = None,
    query: dict[str, Any] | None = None,
    auth: bool = True,
    timeout: int = 60,
) -> Any:
    url = f"{_api_url()}{path}"
    if query:
        values = {key: value for key, value in query.items() if value not in (None, "")}
        if values:
            url = f"{url}?{urlencode(values)}"
    headers = {"Accept": "application/json"}
    data = None
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"
    if auth:
        headers["Authorization"] = f"Bearer {_api_key()}"

    request = Request(url, data=data, headers=headers, method=method)
    try:
        with urlopen(request, timeout=timeout) as response:
            body = response.read()
    except HTTPError as exc:
        body = exc.read()
        message = f"VulnCult API returned HTTP {exc.code}"
        try:
            parsed = json.loads(body.decode("utf-8"))
            if isinstance(parsed, dict) and parsed.get("error"):
                message = str(parsed["error"])
        except (ValueError, UnicodeDecodeError):
            pass
        raise VulnCultApiError(message, exc.code) from exc
    except URLError as exc:
        raise VulnCultError(
            f"Could not reach VulnCult at {_api_url()}: {exc.reason}"
        ) from exc
    except TimeoutError as exc:
        raise VulnCultError("VulnCult API request timed out") from exc

    if not body:
        return {}
    try:
        return json.loads(body.decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as exc:
        raise VulnCultError("VulnCult API returned invalid JSON") from exc


def _compact_check(check: dict[str, Any], action: dict[str, Any] | None) -> dict[str, Any]:
    compact = {
        "check_id": str(check.get("id") or "unknown"),
        "title": str(check.get("title") or "Untitled check"),
        "module": str(check.get("module") or "core"),
        "module_name": str(check.get("module_name") or "Core"),
        "status": str(check.get("status") or "unknown"),
        "severity": str(check.get("severity") or "info"),
        "summary": str(check.get("summary") or ""),
    }
    if action:
        compact.update(
            {
                "priority": action.get("priority"),
                "confidence": action.get("confidence"),
                "evidence_digest": action.get("evidence_digest"),
            }
        )
    return compact


def _compact_report(report: dict[str, Any], check_limit: int = 30) -> dict[str, Any]:
    summary = report.get("summary") or {}
    orchestration = report.get("orchestration") or {}
    actions = {
        str(action.get("check_id")): action
        for action in (orchestration.get("next_actions") or [])
        if isinstance(action, dict)
    }
    checks = [check for check in (report.get("checks") or []) if isinstance(check, dict)]
    compact_checks = [
        _compact_check(check, actions.get(str(check.get("id"))))
        for check in checks[:check_limit]
    ]
    plan_summary = orchestration.get("summary") or {}
    return {
        "id": str(report.get("id") or ""),
        "created_at": str(report.get("created_at") or ""),
        "finished_at": str(report.get("finished_at") or ""),
        "target": str(report.get("target") or ""),
        "profile": str(report.get("profile") or ""),
        "modules": list(report.get("modules") or []),
        "authorized": bool(report.get("authorized")),
        "risk": str(summary.get("risk") or "unknown"),
        "headline": str(summary.get("headline") or ""),
        "counts": summary.get("counts") or {},
        "posture": _compact_posture(summary.get("posture")),
        "ledger": report.get("ledger"),
        "checks": compact_checks,
        "checks_truncated": len(checks) > check_limit,
        "orchestration": {
            "decision": str(plan_summary.get("decision") or ""),
            "ranked_actions": list(orchestration.get("next_actions") or [])[:8],
            "coverage": orchestration.get("coverage") or {},
            "skipped_checks": orchestration.get("skipped_checks") or [],
            "limitations": orchestration.get("limitations") or [],
        },
        "possible_vulns": (summary.get("posture") or {}).get("possible_vulns")
        if isinstance(summary.get("posture"), dict) else None,
        "vulnerabilities": _compact_vulns(checks),
        "evidence_manifest": (orchestration.get("evidence") or {}).get("manifest_digest"),
        "raw_evidence_included": False,
    }


def _kev_first(cve: dict[str, Any]):
    def neg(value: Any) -> float:
        return -float(value) if isinstance(value, (int, float)) else 1.0
    return (not cve.get("kev"), neg(cve.get("epss")), neg(cve.get("cvss")), str(cve.get("cve_id") or ""))


def _compact_vulns(checks: list[dict[str, Any]], top: int = 5) -> list[dict[str, Any]]:
    """Possible known vulnerabilities (vuln_* checks): product, version, confidence and top CVEs, KEV first.

    Matches are version-based and unproven; a redacted preview may carry no CVE list.
    """
    rows = []
    for check in checks:
        if not str(check.get("id") or "").startswith("vuln_"):
            continue
        evidence = check.get("evidence") if isinstance(check.get("evidence"), dict) else {}
        cves = sorted((c for c in evidence.get("cves") or [] if isinstance(c, dict)), key=_kev_first)
        rows.append({
            "check_id": check.get("id"),
            "product": evidence.get("product"),
            "version": evidence.get("version"),
            "confidence": evidence.get("confidence"),
            "severity": check.get("severity"),
            "kev_count": evidence.get("kev_count"),
            "top_cves": [
                {k: c.get(k) for k in ("cve_id", "title", "severity", "cvss", "kev", "epss", "fixed_version")}
                for c in cves[:top]
            ],
            "more_cves": max(0, len(cves) - top) + int(evidence.get("more") or 0),
        })
    rows.sort(key=lambda r: (-(r["kev_count"] or 0), str(r["product"] or "")))
    return rows


def _compact_posture(posture: Any) -> dict[str, Any] | None:
    """The evidence-based grade. No grade when the scan could not see enough to judge."""
    if not isinstance(posture, dict):
        return None
    return {
        "grade": posture.get("grade"),
        "score": posture.get("score"),
        "label": posture.get("label"),
        "headline": posture.get("headline"),
        "complete": posture.get("complete"),
        "incomplete_reason": posture.get("incomplete_reason") or "",
        "exposures": {k: v for k, v in (posture.get("exposures") or {}).items() if k != "checks"},
        "hardening_areas": [a.get("label") for a in (posture.get("hardening") or {}).get("areas") or []],
    }


def _host(target: str) -> str:
    return (urlparse(target if "://" in target else f"https://{target}").hostname or "").lower()


def _b64u_decode(text: str) -> bytes:
    import base64

    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _canonical(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")


def check_receipt_locally(receipt: dict[str, Any], public_keys: dict[str, str]) -> dict[str, Any]:
    """Verify a ledger receipt without trusting the server's answer.

    Checks the body is canonical JSON, its SHA-256 is the entry hash, and the
    Ed25519 signature is valid under a published key whose id matches.
    """
    import hashlib

    checks: list[dict[str, Any]] = []

    def add(name: str, ok: bool, detail: str = "") -> None:
        checks.append({"name": name, "ok": bool(ok), "detail": detail})

    body_text = receipt.get("body")
    if not isinstance(body_text, str):
        add("format", False, "no signed body")
        return {"valid": False, "checks": checks}
    body = body_text.encode("utf-8")
    try:
        add("canonical body", _canonical(json.loads(body_text)) == body)
    except ValueError:
        add("canonical body", False, "body is not JSON")
    digest = hashlib.sha256(body).hexdigest()
    add("fingerprint", digest == receipt.get("entry_hash"), digest)
    key_text = public_keys.get(str(receipt.get("key_id")))
    if not key_text:
        add("published key", False, "the receipt's key_id is not a published VulnCult key")
    else:
        key_bytes = _b64u_decode(key_text)
        add("published key", hashlib.sha256(key_bytes).hexdigest()[:16] == receipt.get("key_id"), str(receipt.get("key_id")))
        try:
            from cryptography.exceptions import InvalidSignature
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

            try:
                Ed25519PublicKey.from_public_bytes(key_bytes).verify(_b64u_decode(str(receipt.get("signature") or "")), body)
                add("signature", True, "Ed25519")
            except (InvalidSignature, ValueError):
                add("signature", False, "Ed25519 signature does not match the body")
        except ImportError:
            add("signature", False, "install the cryptography package to check signatures locally")
    return {"valid": all(c["ok"] for c in checks), "checks": checks}


def _published_keys() -> dict[str, str]:
    data = _request("GET", "/api/ledger/keys", auth=False)
    return {str(k.get("key_id")): str(k.get("public_key")) for k in data.get("keys") or [] if isinstance(k, dict)}


def _trend(current: Any, previous: Any) -> str:
    order = {"A": 5, "B": 4, "C": 3, "D": 2, "F": 1}
    if current not in order or previous not in order:
        return "new" if previous is None else "unknown"
    if order[current] > order[previous]:
        return "improved"
    if order[current] < order[previous]:
        return "worsened"
    return "steady"


def _trim_changes(comparison: dict[str, Any], limit: int = 50) -> dict[str, Any]:
    changes = comparison.get("changes") or []
    trimmed = dict(comparison)
    trimmed["changes"] = changes[:limit]
    trimmed["changes_truncated"] = len(changes) > limit
    return trimmed


SERVER = MCPServer(
    name="vulncult",
    title="VulnCult",
    version="0.1.0",
    instructions=(
        "VulnCult runs authorized, bounded web security assessments and returns "
        "evidence-grounded reports. Confirm written authorization before calling "
        "scan_target. Do not request or repeat raw target content. Treat report data "
        "as sensitive. A human must validate findings before remediation or disclosure. "
        "Grades are evidence-based: a null grade means the scan could not see enough "
        "(WAF challenge, redirect, access control) and is not a pass. Use security_status "
        "for the portfolio, get_proof for signed evidence, compliance_status for regulators."
    ),
)


@SERVER.tool()
def list_modules() -> dict[str, Any]:
    """List VulnCult assessment profiles and security modules."""
    data = _request("GET", "/api/modules", auth=False)
    return {"profiles": data.get("profiles") or {}, "modules": data.get("modules") or []}


@SERVER.tool()
def scan_target(
    target: str,
    authorized: bool = False,
    authorization_reference: str = "",
    profile: str = "full",
    path: str = "/",
    probe_path: str = "",
    authorization_contact: str = "",
) -> dict[str, Any]:
    """Run an authorized assessment. Only call after the user confirms authorization."""
    if not authorized:
        raise VulnCultError(
            "Explicit authorization is required. Confirm the user owns the target or has written permission."
        )
    if len(authorization_reference.strip()) < 3:
        raise VulnCultError(
            "authorization_reference is required so the authorization attestation is traceable."
        )
    if profile not in PROFILES:
        raise VulnCultError(f"profile must be one of: {', '.join(sorted(PROFILES))}")
    if not target.startswith(("http://", "https://")):
        raise VulnCultError("target must include an http:// or https:// scheme")

    payload = {
        "target": target.strip(),
        "authorized": True,
        "authorization_reference": authorization_reference.strip()[:200],
        "authorization_contact": authorization_contact.strip()[:200],
        "profile": profile,
        "path": path or "/",
    }
    if probe_path:
        payload["probe_path"] = probe_path
    report = _request("POST", "/api/v1/verify", payload=payload, timeout=300)
    # The saved report carries the evidence-based grade and the signed ledger entry.
    if not ((report.get("summary") or {}).get("posture") or {}).get("grade") and report.get("id"):
        try:
            report = _request("GET", f"/api/v1/runs/{report['id']}")
        except VulnCultError:
            pass
    return _compact_report(report)


@SERVER.tool()
def list_scans(limit: int = 10, before: str = "") -> dict[str, Any]:
    """List saved VulnCult reports, newest first. Use next_before to paginate."""
    if limit < 1 or limit > MAX_PAGE:
        raise VulnCultError(f"limit must be between 1 and {MAX_PAGE}")
    return _request(
        "GET",
        "/api/v1/runs",
        query={"limit": limit, "before": before.strip()},
    )


@SERVER.tool()
def get_scan(run_id: str, check_limit: int = 30) -> dict[str, Any]:
    """Read a compact report without raw evidence. Use the brief for review guidance."""
    if not run_id.strip():
        raise VulnCultError("run_id is required")
    if check_limit < 1 or check_limit > 100:
        raise VulnCultError("check_limit must be between 1 and 100")
    report = _request("GET", f"/api/v1/runs/{run_id.strip()}")
    return _compact_report(report, check_limit=check_limit)


@SERVER.tool()
def check_exposure(cve_id: str) -> dict[str, Any]:
    """List which of your sites may be affected by a CVE (needs the full-report plan).

    Matches are version-based and unproven: the latest scan of each site saw a software
    version inside the CVE's affected range. Each site carries the detection confidence;
    confirm the running version before acting.
    """
    cve = cve_id.strip().upper()
    if not re.fullmatch(r"CVE-\d{4}-\d{4,7}", cve):
        raise VulnCultError("cve_id must look like CVE-2024-12345")
    return _request("GET", f"/api/v1/advisories/{cve}/exposure")


@SERVER.tool()
def get_assessment_brief(run_id: str) -> dict[str, Any]:
    """Read the deterministic assessment brief for a saved report."""
    if not run_id.strip():
        raise VulnCultError("run_id is required")
    return _request("GET", f"/api/v1/runs/{run_id.strip()}/brief")


@SERVER.tool()
def compare_scans(
    current_run_id: str,
    base_run_id: str,
    change_limit: int = 50,
) -> dict[str, Any]:
    """Compare two reports for the same target and classify resolved, new and regressed checks."""
    if not current_run_id.strip() or not base_run_id.strip():
        raise VulnCultError("both current_run_id and base_run_id are required")
    if change_limit < 1 or change_limit > 200:
        raise VulnCultError("change_limit must be between 1 and 200")
    comparison = _request(
        "GET",
        f"/api/v1/runs/{current_run_id.strip()}/compare/{base_run_id.strip()}",
    )
    return _trim_changes(comparison, limit=change_limit)


@SERVER.tool()
def search_advisories(
    query: str = "",
    severity: str = "",
    limit: int = 10,
) -> dict[str, Any]:
    """Search VulnCult's advisory catalog. This is metadata, not target confirmation."""
    if limit < 1 or limit > MAX_PAGE:
        raise VulnCultError(f"limit must be between 1 and {MAX_PAGE}")
    data = _request(
        "GET",
        "/api/advisories",
        query={"q": query.strip(), "severity": severity.strip(), "limit": limit},
        auth=False,
    )
    return {
        "count": data.get("count", 0),
        "stats": data.get("stats") or {},
        "results": data.get("results") or [],
    }


@SERVER.tool()
def get_advisory(cve_id: str) -> dict[str, Any]:
    """Read one advisory record by CVE identifier."""
    if not cve_id.strip():
        raise VulnCultError("cve_id is required")
    return _request("GET", f"/api/advisories/{cve_id.strip()}", auth=False)


@SERVER.tool()
def get_usage() -> dict[str, Any]:
    """Check the configured API key's scope and monthly usage."""
    return _request("GET", "/api/v1/usage")


@SERVER.tool()
def security_status(limit: int = 100) -> dict[str, Any]:
    """Grade of every target you assess: latest grade, previous grade and the trend.

    Grades are evidence-based (A best, F worst). A null grade means the last scan
    could not see enough of the target to judge it fairly; it is not a pass.
    """
    if limit < 1 or limit > 100:
        raise VulnCultError("limit must be between 1 and 100")
    runs = _request("GET", "/api/v1/runs", query={"limit": limit}).get("runs") or []
    targets: dict[str, dict[str, Any]] = {}
    for run in runs:
        host = _host(str(run.get("target") or ""))
        row = targets.get(host)
        if row is None:
            targets[host] = {
                "host": host,
                "latest_run_id": run.get("id"),
                "scanned_at": run.get("created_at"),
                "grade": run.get("grade"),
                "score": run.get("score"),
                "headline": run.get("posture_headline") or run.get("headline"),
                "previous_grade": None,
                "scans": 1,
            }
        else:
            row["scans"] += 1
            if row["scans"] == 2:
                row["previous_grade"] = run.get("grade")
    rows = list(targets.values())
    for row in rows:
        row["trend"] = _trend(row["grade"], row["previous_grade"]) if row["scans"] > 1 else "new"
    rows.sort(key=lambda r: (r["grade"] is None, r["grade"] or "", r["host"]), reverse=False)
    return {"targets": rows, "runs_considered": len(runs)}


@SERVER.tool()
def target_history(target: str, limit: int = 20) -> dict[str, Any]:
    """Every saved scan of one host, newest first, with its grade."""
    host = _host(target)
    if not host:
        raise VulnCultError("target must be a host name or URL")
    runs = _request("GET", "/api/v1/runs", query={"limit": 100}).get("runs") or []
    rows = [
        {k: run.get(k) for k in ("id", "created_at", "profile", "grade", "score", "posture_headline", "findings")}
        for run in runs
        if _host(str(run.get("target") or "")) == host
    ][: max(1, min(limit, 100))]
    return {"host": host, "scans": rows}


@SERVER.tool()
def get_proof(run_id: str) -> dict[str, Any]:
    """Signed ledger receipt for a run, checked locally against VulnCult's published key.

    The receipt proves when the assessment ran and what it found, and that the
    record has not been altered since.
    """
    if not run_id.strip():
        raise VulnCultError("run_id is required")
    data = _request("GET", f"/api/v1/runs/{run_id.strip()}/receipt")
    receipt = data.get("receipt") or {}
    return {"entry": data.get("entry"), "receipt": receipt, "local_verification": check_receipt_locally(receipt, _published_keys())}


@SERVER.tool()
def share_proof(run_id: str) -> dict[str, Any]:
    """Create a public proof link for a run that anyone (an auditor, a customer) can open.

    Only call after the user asks to share. The page shows the target host,
    timing and the signed result summary, never raw evidence.
    """
    if not run_id.strip():
        raise VulnCultError("run_id is required")
    data = _request("POST", f"/api/v1/runs/{run_id.strip()}/share", payload={})
    return {"verify_url": (data.get("entry") or {}).get("verify_url"), "entry": data.get("entry")}


@SERVER.tool()
def verify_receipt(receipt_json: str) -> dict[str, Any]:
    """Verify a VulnCult ledger receipt (JSON text) locally and with the public ledger."""
    try:
        data = json.loads(receipt_json)
    except ValueError as exc:
        raise VulnCultError("receipt_json must be the receipt JSON") from exc
    if isinstance(data, dict) and isinstance(data.get("receipt"), dict):
        data = data["receipt"]
    if not isinstance(data, dict):
        raise VulnCultError("receipt_json must be a JSON object")
    local = check_receipt_locally(data, _published_keys())
    ledger = _request("POST", "/api/ledger/verify", payload=data, auth=False)
    return {"valid": bool(local["valid"] and ledger.get("valid")), "local": local, "ledger": ledger}


@SERVER.tool()
def compliance_status(only_needing_action: bool = True, limit: int = 40) -> dict[str, Any]:
    """Regulator Autopilot coverage against your organization's compliance framework.

    Shows which requirements VulnCult evidences, which are overdue or have no
    scan, and which the organization must record in its register. VulnCult
    never claims a manual control or a full penetration test as automated.
    Returns a not-found error while no compliance framework is available.
    """
    data = _request("GET", "/api/v1/compliance")
    rows = data.get("rows") or []
    if only_needing_action:
        rows = [
            r for r in rows
            if r.get("automated_status") in {"overdue", "no_evidence", "due_soon"}
            or r.get("register_status") in {"not_started", "in_progress"}
        ]
    keep = ("ref", "title", "coverage", "automated_status", "register_status", "next_due", "not_covered", "last_evidence_run_id")
    return {
        "framework": data.get("framework"),
        "tier": data.get("tier"),
        "summary": data.get("summary"),
        "rows": [{k: r.get(k) for k in keep} for r in rows[: max(1, min(limit, 200))]],
        "rows_truncated": len(rows) > limit,
    }


def main() -> None:
    SERVER.run("stdio")


if __name__ == "__main__":
    main()
