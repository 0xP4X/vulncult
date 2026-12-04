# API reference

The VulnCult API is served from the same origin as the application. Requests and responses use JSON. API access is included with Business and Enterprise subscriptions via a bearer key created from your [account](/account). Free accounts can scan and review a report preview, but cannot create API keys.

## Authentication

Send your API key in the `Authorization` header:

```http
Authorization: Bearer vc_live_example_key
```

The `X-API-Key` header is also accepted. Keys are shown once when created and stored as one-way hashes. A revoked or expired key returns `401`. A key whose owner no longer has an active subscription returns `403` with `subscription_required`.

API keys carry scopes. The default key has:

- `assess` — create assessments.
- `reports` — retrieve reports created by that account.

## Endpoints

| Method | Path | Auth | Purpose |
| --- | --- | --- | --- |
| `GET` | `/api/health` | No | Service status, profiles and module IDs |
| `GET` | `/api/modules` | No | Module catalog and profile definitions |
| `GET` | `/api/advisories` | No | Search the vulnerability intelligence catalog |
| `GET` | `/api/advisories/<cve_id>` | No | Retrieve one advisory; signed-in accounts with the full report also get `my_sites` |
| `POST` | `/api/v1/verify` | Key | Run an authorized assessment |
| `GET` | `/api/v1/runs` | Key | List reports created by your account, newest first |
| `GET` | `/api/v1/runs/<id>` | Key | Retrieve a report created by your account |
| `GET` | `/api/v1/runs/<id>/brief` | Key | Retrieve a deterministic assessment brief |
| `GET` | `/api/v1/runs/<id>/compare/<base-id>` | Key | Compare two runs for the same target |
| `GET`, `POST` | `/api/v1/runs/<id>/receipt` | Key | Signed ledger receipt for a run (signed on request if it was not yet) |
| `POST` | `/api/v1/runs/<id>/share` | Key | Create or return the public proof link |
| `GET` | `/api/v1/advisories/<cve_id>/exposure` | Key | Your sites whose latest scan detected an affected version |
| `GET` | `/api/v1/compliance` | Key | Compliance coverage matrix for your organization |
| `GET` | `/api/v1/usage` | Key | Current key and monthly usage |
| `GET` | `/api/docs` | No | List public documentation |
| `GET` | `/api/docs/<name>` | No | Retrieve one document as rendered HTML |
| `GET` | `/api/legal` | No | List legal and trust documents |
| `GET` | `/api/legal/<slug>` | No | Retrieve one legal document as rendered HTML |
| `GET` | `/api/ledger/keys`, `/api/ledger/checkpoints`, `/api/ledger/head` | No | Public signing keys, checkpoints and chain head of the security ledger |
| `POST` | `/api/ledger/verify` | No | Verify a receipt; see [Verify a proof of assessment](/docs/verify-proof) |

Account signup, sign-in, billing and key management use the website session at `/api/auth/*` and `/api/account/*`. Those routes are intended for the VulnCult web application, not for API-key clients. The signed-in PDF export is `GET /api/runs/<id>/pdf`; it requires an active export entitlement and returns `402` otherwise.

## Run an assessment

```http
POST /api/v1/verify
Authorization: Bearer vc_live_example_key
Content-Type: application/json
```

### Request fields

| Field | Type | Required | Description |
| --- | --- | --- | --- |
| `target` | string | Yes | Target URL, including scheme. |
| `authorized` | boolean | Yes | Must be `true`. |
| `path` | string | No | Path for the baseline probe. Default `/`. |
| `probe_path` | string | No | Additional probe path. Defaults to `path`. |
| `profile` | string | No | One of `full`, `free`, `web`, `transport`, `exposure`, `email`, `edge`, `infrastructure`, `php`, `network`, `ai_code`, `active`, `comprehensive`. Default `full`. |
| `modules` | string[] | No | Non-empty list of explicit module IDs. Overrides the profile. Unknown modules return `400`. |
| `authorization_reference` | string | External targets | Approval, ticket or contract reference. Required for every non-loopback target. |
| `authorization_contact` | string | No | Contact for the authorization record. |
| `auth_cookies` | object | No | Session cookies (`{"name": "value"}`) for an authenticated scan. |
| `auth_headers` | object | No | Extra request headers for an authenticated scan. |
| `auth_basic` | [string, string] | No | `[user, password]` for HTTP Basic authentication. |
| `auth_bearer` | string | No | Bearer token sent in the `Authorization` header. |

### Example

```bash
curl -s https://vulncult.fly.dev/api/v1/verify \
  -H "Authorization: Bearer $VULNCULT_API_KEY" \
  -H 'Content-Type: application/json' \
  -d '{
    "target": "https://app.your-company.com",
    "authorized": true,
    "profile": "full",
    "authorization_reference": "SEC-2026-104"
  }'
```

### Response

A successful request returns the complete report:

```json
{
  "id": "906904b57b0a503959e8",
  "schema_version": "2026.10",
  "created_at": "2026-10-22T18:41:19+00:00",
  "target": "https://app.your-company.com",
  "profile": "full",
  "authorized": true,
  "summary": {
    "risk": "high",
    "headline": "High-risk exposure found — review and remediate",
    "counts": {
      "total": 16,
      "findings": 6,
      "affected": 4,
      "indicators": 2,
      "passed": 6,
      "informational": 4
    },
    "findings": [],
    "modules": ["headers", "cookies", "cors", "methods", "disclosure", "listing", "tls", "exposure", "php2shell"],
    "posture": {
      "method": "vulncult-posture/v3",
      "grade": "B",
      "score": 84,
      "label": "Good",
      "complete": true
    }
  },
  "checks": [],
  "authorization": {
    "attested": true,
    "reference": "SEC-2026-104",
    "policy_version": "2026-10-23"
  },
  "orchestration": {},
  "access": {
    "full_report": true,
    "owned": true,
    "subscriber": true,
    "plan": "business",
    "plan_name": "Business",
    "upgrade_url": "/pricing#plans",
    "preview": false,
    "locked_findings": 0,
    "locked_checks": 0,
    "locked_evidence": false,
    "locked_exports": false
  },
  "ledger": {
    "seq": 1042,
    "entry_hash": "…",
    "shared": false,
    "verify_url": null
  }
}
```

Each check contains `id`, `title`, `status`, `severity`, `summary`, `evidence`, `recommendation`, `duration_ms`, `module` and `module_name`. API-key responses for subscribers include the full fields. Free web previews may omit evidence and recommendations, redact authorization references, and mark truncated checks with `"locked": true`. `access.owned` is `false` for anonymous reports, which are always preview-only.

## Retrieve a report

```http
GET /api/v1/runs/<id>
Authorization: Bearer vc_live_example_key
```

Returns the report if it was created by the same account, with `summary.posture` (grade and score) and `ledger` (its signed ledger entry, or `null`). Reports created by another account return `404`. A caller without a full-report entitlement receives a redacted preview. Report IDs are sensitive; share them only with people who need the findings.

## List reports

```http
GET /api/v1/runs?limit=20&before=2026-10-22T12%3A00%3A00%2B00%3A00
Authorization: Bearer vc_live_example_key
```

Returns a paginated list of the account's saved reports. `limit` is between 1 and 100 and defaults to 20. Pass the returned `next_before` value as `before` to fetch the next page. The response contains `runs`, `limit` and `next_before`; each run includes its `report_version`.

## Assessment brief

```http
GET /api/v1/runs/<id>/brief
Authorization: Bearer vc_live_example_key
```

Returns a deterministic, evidence-grounded brief for a report owned by the same account. The brief contains an executive summary, risk and check counts, module coverage, skipped checks, ranked review items, verification guidance, a manifest digest, guardrails and limitations. It never returns raw response bodies, headers or cookies.

The signed-in equivalent is `GET /api/runs/<id>/brief`. It requires a full-report entitlement and returns `402` for preview-only access.

## Compare runs

```http
GET /api/v1/runs/<id>/compare/<base-id>
Authorization: Bearer vc_live_example_key
```

Compares the current run (`<id>`) with a base run (`<base-id>`). Both must belong to the same account and assess the same target. The response classifies each changed check as `resolved`, `new`, `regressed`, `worsened`, `improved`, `persisted`, `removed`, `verification_gap` or `coverage_gap`, and includes risk and posture deltas plus evidence digests. Raw evidence is not returned.

## Signed receipt and proof link

```http
GET /api/v1/runs/<id>/receipt
POST /api/v1/runs/<id>/share
Authorization: Bearer vc_live_example_key
```

`receipt` returns `entry` (the run's ledger entry) and `receipt` (everything needed to verify it offline). If the run was never signed, it is signed on request; `503` means signing failed and can be retried. `share` also creates the public proof link, or returns the existing one, in `entry.verify_url`. See [Verify a proof of assessment](/docs/verify-proof).

## Exposure to an advisory

```http
GET /api/v1/advisories/<cve_id>/exposure
Authorization: Bearer vc_live_example_key
```

Returns `cve_id` and `sites`: your sites whose latest scan detected a product version inside the advisory's affected range, with the detected version, fixed version and confidence. Matches are version-based, not proven. Requires a full-report entitlement (`402` otherwise); an unknown CVE returns `404`.

## Compliance coverage

```http
GET /api/v1/compliance
Authorization: Bearer vc_live_example_key
```

Returns the compliance coverage matrix for your organization's programme. Returns `404` until your organization has a programme.

## Usage

```http
GET /api/v1/usage
Authorization: Bearer vc_live_example_key
```

Returns the key name, prefix, scopes, monthly limit, requests used this month and remaining requests. A usage call counts toward the monthly allowance. Successful API responses, including usage, include:

```http
X-RateLimit-Limit: 10000
X-RateLimit-Remaining: 9997
Cache-Control: no-store
```

The limit depends on the account plan. Business includes 10,000 requests per key per month; Enterprise uses its contracted limit.

## Errors

| Status | Meaning |
| --- | --- |
| `400` | Invalid target, profile, module, scope or request payload |
| `401` | Missing, invalid, revoked or expired API key |
| `402` | The brief, comparison, exposure lookup or signed-in PDF requires a paid full-report entitlement |
| `403` | The key lacks the required scope or the account has no active subscription |
| `404` | Report, advisory, compliance programme, legal document or documentation page not found |
| `413` | Request body exceeds the configured limit |
| `415` | Request body is not JSON |
| `429` | Rate limit or monthly quota reached |
| `500` | Unexpected verification failure |
| `503` | A run could not be signed for the ledger; retry |

Error bodies use a single message and a stable code where applicable:

```json
{ "error": "Monthly API quota reached.", "code": "quota_exceeded" }
```

## Rate limits

API keys have a monthly request allowance and a short-window request limit. Business includes 10,000 requests per key per month; Enterprise limits are set by contract. Limits are shown on the account page and in successful response headers. When a quota is exhausted, the API returns `429` with a `Retry-After` header. Contact support if you need a higher limit for a legitimate assessment workload.

## Security

- API requests require a key; there is no anonymous API access.
- API keys require an active paid subscription and stop working when it is inactive.
- Keys are shown once, stored as hashes and can be revoked at any time.
- API responses are marked `no-store` and should be handled as sensitive.
- Unowned or anonymous reports are exposed only as previews; full evidence, briefs and PDFs require the owning account.
- The default in-process rate limiter is intended for a single application process. For multiple workers, set `VV_RATE_LIMIT_BACKEND=cache` and `VV_REDIS_URL`; all workers then share counters through Redis. If Redis is unreachable, the limiter logs the failure and falls back to the process-local bucket.
- The API does not modify target systems. Scans are passive by default; active checks and safe proof-of-concept templates run only in the `active` and `comprehensive` profiles, after the authorization attestation, and never change or extract data.
