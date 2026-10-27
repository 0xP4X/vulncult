from __future__ import annotations

import json
import os
from contextvars import ContextVar
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urlparse
from urllib.request import Request, urlopen

from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError

DEFAULT_API_URL = "http://127.0.0.1:8099"
PROFILES = {"full", "web", "infrastructure", "php"}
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
        "checks": compact_checks,
        "checks_truncated": len(checks) > check_limit,
        "orchestration": {
            "decision": str(plan_summary.get("decision") or ""),
            "ranked_actions": list(orchestration.get("next_actions") or [])[:8],
            "coverage": orchestration.get("coverage") or {},
            "skipped_checks": orchestration.get("skipped_checks") or [],
            "limitations": orchestration.get("limitations") or [],
        },
        "evidence_manifest": (orchestration.get("evidence") or {}).get("manifest_digest"),
        "raw_evidence_included": False,
    }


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
        "as sensitive. A human must validate findings before remediation or disclosure."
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
    report = _request("POST", "/api/v1/verify", payload=payload, timeout=120)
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


def main() -> None:
    SERVER.run("stdio")


if __name__ == "__main__":
    main()
