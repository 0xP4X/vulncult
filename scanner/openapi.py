from __future__ import annotations

"""OpenAPI 3.1 contract for the VulnCult public API (v1).

The schema is authored in code rather than imported from Django URL patterns so
that error shapes, scopes and quota semantics stay explicit. Rendered at
/api/openapi.json and consumed by the docs page.
"""

from typing import Any

from verifier import PROFILES

OPENAPI_VERSION = "3.1.0"
API_TITLE = "VulnCult API"
API_VERSION = "1.0.0"
API_DESCRIPTION = (
    "Run bounded, authorization-attested assessments and retrieve evidence-grounded "
    "reports. Every assessment requires an authorized target and a traceable "
    "authorization reference; raw response evidence is never returned."
)


def _error_response(description: str, status: str) -> dict[str, Any]:
    return {
        "description": description,
        "content": {
            "application/json": {
                "schema": {"$ref": "#/components/schemas/Error"},
                "examples": {"status": {"value": {"status": status}}},
            }
        },
    }


def _auth_responses() -> dict[str, Any]:
    return {
        "401": _error_response("Missing or invalid API key.", "401"),
        "403": _error_response(
            "Key lacks the required scope, or no active subscription.", "403"
        ),
        "429": _error_response("Monthly quota or burst rate limit exceeded.", "429"),
    }


def _run_id_parameter() -> dict[str, Any]:
    return {
        "name": "run_id",
        "in": "path",
        "required": True,
        "schema": {"type": "string", "maxLength": 64},
    }


def _ledger_responses() -> dict[str, Any]:
    return {
        "200": {
            "description": "Ledger entry and a receipt that can be verified offline.",
            "content": {
                "application/json": {
                    "schema": {"$ref": "#/components/schemas/LedgerReceipt"}
                }
            },
        },
        "404": _error_response("Run not found for this account.", "404"),
        "503": _error_response("The run could not be signed; retry.", "503"),
        **_auth_responses(),
    }


def build_openapi_schema(servers: list[str]) -> dict[str, Any]:
    return {
        "openapi": OPENAPI_VERSION,
        "info": {
            "title": API_TITLE,
            "version": API_VERSION,
            "description": API_DESCRIPTION,
        },
        "servers": [{"url": server} for server in servers],
        "tags": [
            {"name": "Assessments", "description": "Start and monitor bounded scans."},
            {"name": "Reports", "description": "Retrieve and compare saved reports."},
            {"name": "Advisories", "description": "Advisory exposure across your sites."},
            {"name": "Account", "description": "API key usage and limits."},
        ],
        "paths": {
            "/api/v1/verify": {
                "post": {
                    "operationId": "startAssessment",
                    "summary": "Run an assessment against an authorized target.",
                    "tags": ["Assessments"],
                    "security": [{"bearerAuth": []}],
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json": {
                                "schema": {"$ref": "#/components/schemas/VerifyRequest"}
                            }
                        },
                    },
                    "responses": {
                        "200": {
                            "description": "Assessment completed synchronously; report returned.",
                            "content": {
                                "application/json": {
                                    "schema": {"$ref": "#/components/schemas/Report"}
                                }
                            },
                        },
                        "202": {
                            "description": "Assessment queued for background execution.",
                            "content": {
                                "application/json": {
                                    "schema": {"$ref": "#/components/schemas/AssessmentJob"}
                                }
                            },
                        },
                        "400": _error_response(
                            "Target rejected (scope, scheme or length), missing authorization, "
                            "or unknown profile/module.",
                            "400",
                        ),
                        **_auth_responses(),
                        "409": _error_response(
                            "Too many concurrent assessments for this account.", "409"
                        ),
                        "503": _error_response("Scanner capacity exhausted.", "503"),
                    },
                }
            },
            "/api/v1/runs": {
                "get": {
                    "operationId": "listRuns",
                    "summary": "List runs owned by the API key's account, newest first.",
                    "tags": ["Reports"],
                    "security": [{"bearerAuth": []}],
                    "parameters": [
                        {
                            "name": "limit",
                            "in": "query",
                            "schema": {"type": "integer", "minimum": 1, "maximum": 100},
                            "description": "Page size (default 20).",
                        },
                        {
                            "name": "before",
                            "in": "query",
                            "schema": {"type": "string", "format": "date-time"},
                            "description": "Return runs created strictly before this timestamp.",
                        },
                    ],
                    "responses": {
                        "200": {
                            "description": "Run list with pagination cursor.",
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "properties": {
                                            "runs": {
                                                "type": "array",
                                                "items": {"$ref": "#/components/schemas/RunSummary"},
                                            },
                                            "limit": {"type": "integer"},
                                            "next_before": {
                                                "type": ["string", "null"],
                                                "format": "date-time",
                                            },
                                        },
                                        "required": ["runs", "limit", "next_before"],
                                    }
                                }
                            },
                        },
                        **_auth_responses(),
                    },
                }
            },
            "/api/v1/runs/{run_id}": {
                "get": {
                    "operationId": "getRun",
                    "summary": "Retrieve the report for a run.",
                    "description": (
                        "Full report, or a redacted preview when the account has no full-report "
                        "entitlement. Includes summary.posture (grade and score) and the run's "
                        "ledger entry."
                    ),
                    "tags": ["Reports"],
                    "security": [{"bearerAuth": []}],
                    "parameters": [
                        {
                            "name": "run_id",
                            "in": "path",
                            "required": True,
                            "schema": {"type": "string", "maxLength": 64},
                        }
                    ],
                    "responses": {
                        "200": {
                            "description": "Full report, or redacted preview without a full-report entitlement.",
                            "content": {
                                "application/json": {
                                    "schema": {"$ref": "#/components/schemas/Report"}
                                }
                            },
                        },
                        "404": _error_response("Run not found for this account.", "404"),
                        **_auth_responses(),
                    },
                }
            },
            "/api/v1/runs/{run_id}/brief": {
                "get": {
                    "operationId": "getRunBrief",
                    "summary": "Retrieve the evidence-grounded assessment brief.",
                    "tags": ["Reports"],
                    "security": [{"bearerAuth": []}],
                    "parameters": [
                        {
                            "name": "run_id",
                            "in": "path",
                            "required": True,
                            "schema": {"type": "string", "maxLength": 64},
                        }
                    ],
                    "responses": {
                        "200": {
                            "description": "Assessment brief.",
                            "content": {
                                "application/json": {
                                    "schema": {"$ref": "#/components/schemas/AssessmentBrief"}
                                }
                            },
                        },
                        "402": _error_response(
                            "Active full-report subscription required.", "402"
                        ),
                        "404": _error_response("Run not found for this account.", "404"),
                        **_auth_responses(),
                    },
                }
            },
            "/api/v1/advisories/{cve_id}/exposure": {
                "get": {
                    "operationId": "getAdvisoryExposure",
                    "summary": "List your sites that may be affected by a CVE.",
                    "description": (
                        "Sites whose latest scan detected a software version inside the CVE's affected range. "
                        "Matches are version-based, not proven; each site carries the detection confidence."
                    ),
                    "tags": ["Advisories"],
                    "security": [{"bearerAuth": []}],
                    "parameters": [
                        {
                            "name": "cve_id",
                            "in": "path",
                            "required": True,
                            "schema": {"type": "string", "pattern": "^CVE-\\d{4}-\\d{4,7}$"},
                        }
                    ],
                    "responses": {
                        "200": {
                            "description": "Possibly affected sites.",
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "required": ["cve_id", "sites"],
                                        "properties": {
                                            "cve_id": {"type": "string"},
                                            "sites": {
                                                "type": "array",
                                                "items": {
                                                    "type": "object",
                                                    "properties": {
                                                        "hostname": {"type": "string"},
                                                        "run_id": {"type": "string"},
                                                        "product": {"type": "string"},
                                                        "version": {"type": "string"},
                                                        "fixed_version": {"type": ["string", "null"]},
                                                        "confidence": {"type": "string", "enum": ["high", "medium", "low"]},
                                                        "scanned_at": {"type": "string", "format": "date-time"},
                                                    },
                                                },
                                            },
                                        },
                                    }
                                }
                            },
                        },
                        "402": _error_response(
                            "Active full-report subscription required.", "402"
                        ),
                        "404": _error_response("Advisory not found.", "404"),
                        **_auth_responses(),
                    },
                }
            },
            "/api/v1/runs/{run_id}/compare/{base_id}": {
                "get": {
                    "operationId": "compareRuns",
                    "summary": "Compare a run against a baseline run.",
                    "tags": ["Reports"],
                    "security": [{"bearerAuth": []}],
                    "parameters": [
                        {
                            "name": "run_id",
                            "in": "path",
                            "required": True,
                            "schema": {"type": "string", "maxLength": 64},
                        },
                        {
                            "name": "base_id",
                            "in": "path",
                            "required": True,
                            "schema": {"type": "string", "maxLength": 64},
                        },
                    ],
                    "responses": {
                        "200": {
                            "description": "Change review between the two reports.",
                            "content": {
                                "application/json": {
                                    "schema": {"$ref": "#/components/schemas/ChangeReview"}
                                }
                            },
                        },
                        "402": _error_response(
                            "Active full-report subscription required.", "402"
                        ),
                        "404": _error_response("Run not found for this account.", "404"),
                        **_auth_responses(),
                    },
                }
            },
            "/api/v1/runs/{run_id}/receipt": {
                "get": {
                    "operationId": "getRunReceipt",
                    "summary": "Retrieve the signed ledger receipt for a run.",
                    "description": "Signs the run first if it has not been signed yet.",
                    "tags": ["Reports"],
                    "security": [{"bearerAuth": []}],
                    "parameters": [_run_id_parameter()],
                    "responses": _ledger_responses(),
                },
                "post": {
                    "operationId": "signRunReceipt",
                    "summary": "Sign the run if needed and return its ledger receipt.",
                    "tags": ["Reports"],
                    "security": [{"bearerAuth": []}],
                    "parameters": [_run_id_parameter()],
                    "responses": _ledger_responses(),
                },
            },
            "/api/v1/runs/{run_id}/share": {
                "post": {
                    "operationId": "shareRun",
                    "summary": "Create or return the public proof link for a run.",
                    "description": "The link is returned in entry.verify_url.",
                    "tags": ["Reports"],
                    "security": [{"bearerAuth": []}],
                    "parameters": [_run_id_parameter()],
                    "responses": _ledger_responses(),
                }
            },
            "/api/v1/compliance": {
                "get": {
                    "operationId": "getCompliance",
                    "summary": "Compliance coverage matrix for the key owner's organization.",
                    "tags": ["Account"],
                    "security": [{"bearerAuth": []}],
                    "responses": {
                        "200": {
                            "description": "Coverage matrix for the organization's active programme.",
                            "content": {"application/json": {"schema": {"type": "object"}}},
                        },
                        "404": _error_response("No compliance programme yet.", "404"),
                        **_auth_responses(),
                    },
                }
            },
            "/api/v1/usage": {
                "get": {
                    "operationId": "getUsage",
                    "summary": "Current API key and monthly quota status.",
                    "tags": ["Account"],
                    "security": [{"bearerAuth": []}],
                    "responses": {
                        "200": {
                            "description": "Key metadata and quota counters.",
                            "content": {
                                "application/json": {
                                    "schema": {"$ref": "#/components/schemas/Usage"}
                                }
                            },
                        },
                        **_auth_responses(),
                    },
                }
            },
        },
        "components": {
            "securitySchemes": {
                "bearerAuth": {
                    "type": "http",
                    "scheme": "bearer",
                    "description": (
                        "Send the API key as `Authorization: Bearer <key>` or `X-API-Key: <key>`. "
                        "Keys are prefixed `vc_live_` and shown once at creation."
                    ),
                }
            },
            "schemas": {
                "Error": {
                    "type": "object",
                    "properties": {
                        "error": {"type": "string"},
                        "code": {
                            "type": "string",
                            "description": (
                                "Stable machine-readable code such as missing_api_key, "
                                "insufficient_scope, quota_exceeded or assessment_limit."
                            ),
                        },
                    },
                    "required": ["error"],
                },
                "VerifyRequest": {
                    "type": "object",
                    "properties": {
                        "target": {
                            "type": "string",
                            "description": "Absolute http(s) URL of the authorized target.",
                        },
                        "profile": {
                            "type": "string",
                            "enum": list(PROFILES),
                            "default": "full",
                            "description": "Module selection preset.",
                        },
                        "modules": {
                            "type": "array",
                            "items": {"type": "string"},
                            "description": "Explicit module list; overrides profile.",
                        },
                        "path": {
                            "type": "string",
                            "default": "/",
                            "description": "Request path to probe.",
                        },
                        "authorized": {
                            "type": "boolean",
                            "const": True,
                            "description": "Must be true; requests are otherwise rejected.",
                        },
                        "authorization_reference": {
                            "type": "string",
                            "maxLength": 200,
                            "description": (
                                "Change/ticket ID linking the assessment to written permission. "
                                "Auto-generated when omitted."
                            ),
                        },
                        "authorization_contact": {
                            "type": "string",
                            "maxLength": 200,
                            "description": "Optional contact recorded alongside the attestation.",
                        },
                        "probe_path": {
                            "type": "string",
                            "description": "Additional probe path. Defaults to path.",
                        },
                        "auth_cookies": {
                            "type": "object",
                            "additionalProperties": {"type": "string"},
                            "description": "Session cookies (name to value) for an authenticated scan.",
                        },
                        "auth_headers": {
                            "type": "object",
                            "additionalProperties": {"type": "string"},
                            "description": "Extra request headers for an authenticated scan.",
                        },
                        "auth_basic": {
                            "type": "array",
                            "items": {"type": "string"},
                            "minItems": 2,
                            "maxItems": 2,
                            "description": "[user, password] for HTTP Basic authentication.",
                        },
                        "auth_bearer": {
                            "type": "string",
                            "description": "Bearer token sent in the Authorization header.",
                        },
                    },
                    "required": ["target", "authorized"],
                },
                "Check": {
                    "type": "object",
                    "properties": {
                        "id": {"type": "string"},
                        "title": {"type": "string"},
                        "module": {"type": "string"},
                        "module_name": {"type": "string"},
                        "status": {
                            "type": "string",
                            "enum": ["pass", "fail", "warn", "unknown", "info", "confirmed"],
                        },
                        "severity": {
                            "type": "string",
                            "enum": ["critical", "high", "medium", "low", "info"],
                        },
                        "summary": {"type": "string"},
                        "recommendation": {"type": "string"},
                        "evidence": {"type": "object"},
                        "confidence": {"type": "string", "enum": ["high", "medium", "low"]},
                        "duration_ms": {"type": ["integer", "null"]},
                    },
                    "required": ["id", "title", "status", "severity"],
                },
                "Report": {
                    "type": "object",
                    "properties": {
                        "id": {"type": "string"},
                        "target": {"type": "string"},
                        "profile": {"type": "string"},
                        "risk": {
                            "type": "string",
                            "enum": ["critical", "high", "medium", "low", "info"],
                        },
                        "headline": {"type": "string"},
                        "checks": {"type": "array", "items": {"$ref": "#/components/schemas/Check"}},
                        "summary": {"type": "object"},
                        "authorization": {"type": "object"},
                        "orchestration": {"type": "object"},
                        "modules": {"type": "array", "items": {"type": "string"}},
                    },
                    "required": ["id", "target", "risk", "checks"],
                },
                "RunSummary": {
                    "type": "object",
                    "properties": {
                        "id": {"type": "string"},
                        "target": {"type": "string"},
                        "profile": {"type": "string"},
                        "risk": {"type": "string"},
                        "findings": {"type": "integer"},
                        "created_at": {"type": "string", "format": "date-time"},
                        "modules": {"type": "array", "items": {"type": "string"}},
                    },
                    "required": ["id", "target", "created_at"],
                },
                "AssessmentJob": {
                    "type": "object",
                    "properties": {
                        "id": {"type": "string", "format": "uuid"},
                        "status": {
                            "type": "string",
                            "enum": ["queued", "running", "succeeded", "failed"],
                        },
                        "stage": {"type": "string"},
                        "progress": {"type": "integer", "minimum": 0, "maximum": 100},
                        "run_id": {"type": ["string", "null"]},
                        "error": {"type": "string"},
                    },
                    "required": ["id", "status", "progress"],
                },
                "AssessmentBrief": {
                    "type": "object",
                    "properties": {
                        "executive_summary": {"type": "string"},
                        "priority_actions": {"type": "array", "items": {"type": "object"}},
                        "verification_plan": {"type": "array", "items": {"type": "object"}},
                        "coverage": {"type": "object"},
                        "guardrails": {"type": "array", "items": {"type": "string"}},
                        "evidence": {"type": "object"},
                    },
                    "required": ["executive_summary", "priority_actions"],
                },
                "ChangeReview": {
                    "type": "object",
                    "properties": {
                        "baseline": {"type": "object"},
                        "current": {"type": "object"},
                        "added": {"type": "array", "items": {"type": "object"}},
                        "resolved": {"type": "array", "items": {"type": "object"}},
                        "changed": {"type": "array", "items": {"type": "object"}},
                    },
                    "required": ["baseline", "current"],
                },
                "LedgerReceipt": {
                    "type": "object",
                    "properties": {
                        "entry": {
                            "type": "object",
                            "properties": {
                                "seq": {"type": "integer"},
                                "entry_hash": {"type": "string"},
                                "recorded_at": {"type": "string", "format": "date-time"},
                                "key_id": {"type": "string"},
                                "shared": {"type": "boolean"},
                                "verify_url": {"type": ["string", "null"]},
                                "can_share": {"type": "boolean"},
                                "checkpointed": {"type": "boolean"},
                            },
                        },
                        "receipt": {
                            "type": "object",
                            "properties": {
                                "format": {"type": "string", "const": "vulncult-receipt/v1"},
                                "seq": {"type": "integer"},
                                "entry_hash": {"type": "string"},
                                "body": {"type": "object"},
                                "signature": {"type": "string"},
                                "key_id": {"type": "string"},
                                "public_key": {"type": "string"},
                                "algorithm": {"type": "string"},
                            },
                        },
                    },
                    "required": ["entry", "receipt"],
                },
                "Usage": {
                    "type": "object",
                    "properties": {
                        "key": {
                            "type": "object",
                            "properties": {
                                "id": {"type": "string"},
                                "name": {"type": "string"},
                                "prefix": {"type": "string"},
                                "masked": {"type": "string"},
                                "scopes": {"type": "array", "items": {"type": "string"}},
                                "created_at": {"type": "string", "format": "date-time"},
                                "last_used_at": {
                                    "type": ["string", "null"],
                                    "format": "date-time",
                                },
                                "expires_at": {"type": ["string", "null"], "format": "date-time"},
                                "active": {"type": "boolean"},
                            },
                        },
                        "limits": {
                            "type": "object",
                            "properties": {
                                "monthly_requests": {"type": "integer"},
                                "used_this_month": {"type": "integer"},
                                "remaining_this_month": {"type": "integer"},
                            },
                        },
                    },
                    "required": ["key", "limits"],
                },
            },
        },
    }
