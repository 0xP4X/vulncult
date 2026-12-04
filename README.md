# VulnCult.com

VulnCult is a focused vulnerability assessment platform for web applications and
infrastructure. It runs a bounded catalog of checks, attaches evidence to every
result and produces a portable report with clear remediation guidance.

PHP2Shell is one runtime module in the catalog. The platform also covers security
headers, cookie policy, CORS, HTTP methods, CSP, clickjacking, information leakage,
TLS and redirects, sensitive files, API discovery, CDN/WAF detection and email
authentication.

## What it does

- **Assesses in layers.** 43 modules cover web policy, transport, exposure, edge,
  email, PHP runtime, network, AI-generated-code risks and known vulnerabilities.
- **Requires authorization.** Every scan needs an explicit authorization flag and
  the target must resolve inside the configured allowlist.
- **Records evidence.** Each finding includes what was observed, confidence,
  remediation and the limits of the check.
- **Stores reports locally.** Run records live in the deployment database. The
  browser keeps a small report summary and link for `/history`; no results are
  uploaded to a third party.
- **Gates paid report detail.** Free scans return a short preview; Business and
  Enterprise unlock full evidence, remediation, PDF/JSON exports and saved report
  access. API access is subscription-only.
- **Orchestrates deterministically.** Reports include ranked next actions, coverage
  gaps, skipped checks, limitations and a SHA-256 evidence manifest. No generative
  model invents findings.
- **Provides an AI-facing evidence layer.** Deterministic assessment briefs and
  change reviews summarize verified scanner output for Claude Code and other MCP
  clients. The scanner remains the source of truth; raw response evidence is not
  sent to the model.
- **Handles legal and consent state.** Terms, privacy, cookies, DPA, security, AI,
  subprocessor, disclosure and refund documents are served from versioned Markdown.
  Analytics and marketing choices are recorded server-side; analytics remains opt-in.
- **Keeps payments optional and honest.** Paystack checkout, callbacks and signed
  webhooks are supported when keys and plan codes are configured. Without them the
  product shows a request-access path instead of a fake checkout.
- **Maintains a cross-vendor intelligence catalog.** A daily sync from NVD, OSV,
  CISA KEV and FIRST EPSS populates CVE metadata, exploitation status and product
  ranges. The catalog is
  browsable at `/intelligence`; imported metadata is not a confirmed finding.

## Plans and report access

The Free plan does not require an account. It includes one limited scan
every 24 hours using the headers and cookies modules, the preview report and local
browser history. Reports in the preview show one finding and three checks without
evidence, remediation or orchestration.

Business is billed monthly through Paystack and unlocks full reports, PDF/JSON
exports, saved account reports, 10,000 API requests per month and up to five API
keys. Enterprise adds a contracted API limit and commercial terms by order form.
API keys stop working when the subscription is inactive, expired or canceled.

## Architecture

- `server/` — Django settings, URLs, WSGI/ASGI entry points.
- `scanner/` — Django app: models, API views, services, documents, legal, payments,
  middleware, orchestrator and tests.
- `scanner/nvd.py`, `scanner/cveorg.py` — CVE metadata parsers and enrichment.
- `scanner/management/commands/` — KEV/NVD imports and advisory enrichment.
- `verifier.py` — allowlist enforcement, HTTP probes, checks and summary logic.
- `vulnerabilities/` — vulnerability metadata loaded at runtime.
- `legal/` — versioned legal and trust Markdown.
- `frontend/` — React, TypeScript, Vite, Tailwind CSS and Phosphor icons.
- `static/spa/` — production frontend build served by Django.
- `claude-plugin/` — Claude Code plugin, MCP server and assessment commands.
- `mcp_server/` — local MCP launcher and optional remote ASGI bridge.
- `lab.py` and `../lab/webroot` — optional loopback PHP laboratory.
- `app.py` — legacy Flask entry point retained for rollback; disabled unless
  `VV_LEGACY_APP_ENABLED=1` and protected by `VV_LEGACY_ADMIN_TOKEN`. Django is
  the supported backend.

## Quick start

```bash
cd vulncult
python3 -m pip install -r requirements.txt
cp .env.example .env
# Replace VV_SECRET_KEY with a generated value before using this beyond local dev.
python3 manage.py migrate
cd frontend
npm install
NODE_OPTIONS=--dns-result-order=ipv4first npm run build
cd ..
# Public site and API
python3 -m uvicorn server.asgi:application --host 127.0.0.1 --port 8099
# Operator console, in a second terminal (local-only)
VV_SURFACE=admin python3 -m uvicorn server.asgi:application --host 127.0.0.1 --port 8100
```

`server/settings.py` loads `.env` from the project root automatically, and real
process environment variables always win over values in the file. Keep `.env`
private; it is ignored by Git. `.env.example` documents every supported setting.

Open <http://127.0.0.1:8099> for the public site. The public process serves only
the built SPA and the API; `/admin/` is intentionally unavailable there. Public
scope accepts globally routable targets and rejects loopback, private and
link-local addresses. To assess an internal or local target, use
`VV_VERIFY_SCOPE=configured` with `VV_ALLOWED_CIDRS`. If PHP is not installed, the
bundled lab cannot start; scanning an authorized external target still works.

## Operator console (Django admin)

The operator console runs as a separate local-only process at
<http://127.0.0.1:8100/admin/>. It has an independent URL surface and isolated
admin session/CSRF cookies (`admin_sessionid`, `admin_csrftoken`) scoped to
`/admin`, so customer sessions and operator sessions cannot collide. The public
site returns 404 for `/admin`, and the console returns 404 for public pages and
API routes.

Create an operator account with:

```bash
python3 manage.py createsuperuser
```

The console opens on a custom operational dashboard with live assessment and
advisory metrics, a severity donut, 14-day activity chart, workflow coverage,
recent reports, and an SVG pipeline diagram. Run history is available under
**Scanner → Runs**, the advisory catalog under **Scanner → Advisories**, and
account management under **Authentication and Authorization**. Staff can use the
persistent operator chat at `/admin/ops-chat/` for review notes and handoffs.

Keep the console private:

- Bind it to `127.0.0.1`; never expose port `8100` directly to the internet.
- In production, put it behind HTTPS and a VPN, IP allowlist, or SSO-aware
  reverse proxy on a dedicated admin hostname. Firewall the port from the public
  internet.
- Use a unique, long operator password and add 2FA at the reverse proxy if
  available. Admin login attempts are already throttled to 8 per 10 minutes.
- Delete the local demo account and change the bootstrap admin password before
  production use.
- Set `VV_ENV=production`, a strong `VV_SECRET_KEY`, secure cookies, HTTPS
  redirect/HSTS, Redis-backed rate limits, and verified-email enforcement.

Set `VV_SECRET_KEY` to a stable value in any deployment where admin sessions must
survive a process restart.

For frontend development:

```bash
cd frontend
VV_API_PROXY='http://127.0.0.1:8099' npm run dev
```

## Vulnerability intelligence

The catalog is cross-vendor. It is not tied to PHP or to the built-in scan
modules. The worker syncs it daily from NVD, OSV, CISA KEV and FIRST EPSS; run
the same sync by hand with:

```bash
python3 manage.py sync_vulnerability_catalogue
```

The importers below remain for manual seeding and enrichment:

```bash
# All known-exploited records from CISA KEV (use a positive limit for a subset)
python3 manage.py import_cisa_kev --limit 0

# CVSS, descriptions and product ranges from CVE.org
python3 manage.py enrich_advisories --limit 0 --missing-only --workers 6

# Alternatively, import NVD records for common product families
python3 manage.py import_nvd_cves --preset common --per-selector 10 --limit 100
```

Imports are idempotent and preserve operator workflow fields. `--limit 0` means
all records. `enrich_advisories` keeps CVE.org fetches parallel while serializing
database writes; `--workers 6` is a reasonable starting point. In the admin,
review a record, add a `check_id`, and move its status to **Check implemented**
or **Lab verified** only when that is true. The public catalog labels everything
else as metadata only.

Browse the catalog at <http://127.0.0.1:8099/intelligence>. The API is documented
in [docs/03-API.md](docs/03-API.md).

## AI and MCP access

VulnCult exposes reports to AI clients through MCP. The hosted service serves it
over Streamable HTTP at `https://vulncult.fly.dev/mcp` (bearer API key):

```bash
claude mcp add --transport http vulncult https://vulncult.fly.dev/mcp \
  --header "Authorization: Bearer $VULNCULT_API_KEY"
```

Locally, the same tools run as a stdio server or Claude Code plugin. The
server returns compact findings, deterministic assessment briefs, change reviews
and advisory metadata. It does not expose raw response bodies, headers or cookies
and never generates findings.

```bash
python3 -m pip install -r claude-plugin/server/requirements.txt
claude --plugin-dir "$PWD/claude-plugin"
```

Set the plugin API URL to the running instance, such as
`http://127.0.0.1:8099`, and provide a Business/Enterprise API key. The plugin
adds `/vulncult:status`, `/vulncult:assess`, `/vulncult:triage`,
`/vulncult:verify-fix`, `/vulncult:proof` and `/vulncult:compliance`, plus tools
for scans, grades, briefs, comparisons, signed proof, advisories, exposure and
usage. Scans require explicit
authorization and a traceable authorization reference.

Other MCP clients can launch `mcp_server/server.py` with `VULNCULT_API_URL` and
`VULNCULT_API_KEY`. To expose the same tools over Streamable HTTP at `/mcp`, set
`VV_MCP_REMOTE=1` and restart the ASGI service. HTTP clients authenticate with
`Authorization: Bearer <api-key>`; run behind TLS in production. See
[docs/06-AI-AND-MCP.md](docs/06-AI-AND-MCP.md) for the security model and
[docs/04-API-ACCESS.md](docs/04-API-ACCESS.md) for key management.

## CLI

```bash
git clone https://github.com/0xP4X/vulncult && cd vulncult
cargo install --path crates/vulncult-cli --locked
```

See [docs/09-CLI.md](docs/09-CLI.md) for commands and flags.

## Migrating existing runs

The previous Flask deployment stored history in `runs/runs.json`. Import it into
the Django database once:

```bash
python3 manage.py import_legacy_runs
```

The command skips duplicate run IDs and keeps the newest `VV_MAX_RUNS` records.

## Configuration

Configuration comes from the environment. No deployment paths, credentials,
allowlists or retention limits need to be edited in source.

| Variable | Default | Purpose |
| --- | --- | --- |
| `VV_ENV` | `development` | Set to `production` to require a stable secret and disable debug |
| `VV_SECRET_KEY` | random per process | Django signing key; set a stable value in production |
| `VV_DEBUG` | `0` | Enable Django debug output |
| `VV_ALLOWED_HOSTS` | `127.0.0.1,localhost,[::1]` | HTTP Host allowlist |
| `VV_CSRF_TRUSTED_ORIGINS` | empty | Trusted HTTPS origins behind a proxy |
| `VV_TRUST_PROXY` | `0` | Trust `X-Forwarded-For` from a trusted local proxy |
| `VV_DATABASE_URL` | empty | PostgreSQL URL, e.g. `postgresql://user:pass@host:5432/vulncult`; overrides `VV_DATABASE_PATH` |
| `VV_DATABASE_PATH` | `runs/vulncult.sqlite3` | SQLite database location when `VV_DATABASE_URL` is empty |
| `VV_DATABASE_CONN_MAX_AGE` | `60` | Persistent PostgreSQL connection age in seconds |
| `VV_MAX_RUNS` | `100` | Retained run count |
| `VV_ASSESSMENT_AUTOSTART` | `1` | Start background assessment threads in the web process |
| `VV_ASSESSMENT_MAX_ACTIVE` | `3` | Maximum queued or running jobs per account |
| `VV_ASSESSMENT_JOB_TIMEOUT` | `900` | Seconds before an interrupted running job is requeued |
| `VV_ASSESSMENT_POLL_INTERVAL` | `2` | Worker poll interval in seconds |
| `VV_RATE_LIMIT` | `12` | Verification requests per window |
| `VV_RATE_WINDOW` | `60` | Rate-limit window in seconds |
| `VV_RATE_LIMIT_BACKEND` | `memory` | Set to `cache` to share rate limits across workers; requires `VV_REDIS_URL` |
| `VV_REDIS_URL` | empty | Redis URL for the shared cache and cache-backed rate limiter |
| `VV_MAX_CONCURRENT` | `2` | Concurrent scans in the process |
| `VV_SCAN_SEMAPHORE_TIMEOUT` | `30` | Seconds a background assessment waits for scanner capacity |
| `VV_ALLOWED_TARGET_PORTS` | `80,443,8080,8443` | External target ports; loopback lab ports are exempt |
| `VV_BLOCKED_TARGETS` | empty | Emergency hostname or IP/CIDR blocklist; hostnames also block subdomains |
| `VV_MAX_REQUESTS_PER_SCAN` | `120` | Hard outbound request budget for one scan |
| `VV_SCAN_TIMEOUT` | `120` | Hard wall-clock deadline for one scan |
| `VV_SCANNER_USER_AGENT` | `VulnCultScanner/2.0 ...` | User-Agent sent by scanner requests |
| `VV_ALLOWED_CIDRS` | `127.0.0.0/8,::1/128` | Allowed target networks when `VV_VERIFY_SCOPE=configured` |
| `VV_VERIFY_SCOPE` | `configured` | Target scope mode: `configured`, `public` or `loopback` |
| `VV_VULNERABILITIES_DIR` | `vulnerabilities/` | Vulnerability catalog directory |
| `VV_AUTOSTART_LAB` | `0` | Start the managed lab with the API |
| `VV_LAB_URL` | `http://127.0.0.1:18080` | Bundled laboratory URL |
| `VV_LAB_WEBROOT` | `../lab/webroot` | Laboratory document root |
| `VV_LAB_SESSION_DIR` | `/tmp/vv-sessions` | Laboratory session directory |
| `VV_PHP_BINARY` | `php` from `PATH` | PHP binary for the managed lab |
| `VV_API_PROXY` | `http://127.0.0.1:8099` | Vite development proxy target |
| `VV_MCP_REMOTE` | `0` | Enable Streamable HTTP MCP at `/mcp` |
| `VV_MCP_API_URL` | `VV_SITE_URL` | API base used by remote MCP tools; the endpoint accepts only hosts in `VV_ALLOWED_HOSTS` |
| `VV_MAX_REQUEST_BYTES` | `65536` | Maximum JSON API request body |
| `VV_SESSION_AGE` | `28800` | Session lifetime in seconds |
| `VV_SECURE_COOKIES` | production only | Require secure session and CSRF cookies |
| `VV_SSL_REDIRECT` | production only | Redirect HTTP to HTTPS |
| `VV_HSTS_SECONDS` | `31536000` in production | HSTS max-age; `0` disables the header |
| `VV_HSTS_INCLUDE_SUBDOMAINS` | `0` | Include subdomains in the HSTS policy |
| `VV_HSTS_PRELOAD` | `0` | Request HSTS preload eligibility |
| `VV_ANALYTICS_ENABLED` | `1` | Record first-party analytics events |
| `VV_ANALYTICS_REQUIRE_CONSENT` | `1` | Require opt-in before analytics |
| `VV_ANALYTICS_CONSENT_DAYS` | `180` | Consent cookie lifetime |
| `VV_ANALYTICS_RETENTION_DAYS` | `90` | Analytics retention guidance for pruning |
| `VV_LEGAL_VERSION` | `2026-10-23` | Published legal document version |
| `VV_LEGAL_ENTITY` | `VulnCult` | Operator name substituted into legal documents |
| `VV_SITE_URL` | `http://127.0.0.1:8099` | Public origin used for callbacks, email links and the console portal link |
| `VV_EMAIL_BACKEND` | console in development, SMTP in production | Django email backend for verification and password-reset delivery |
| `VV_EMAIL_HOST` | `localhost` | SMTP host |
| `VV_EMAIL_PORT` | `25` | SMTP port |
| `VV_EMAIL_HOST_USER` | empty | SMTP username |
| `VV_EMAIL_HOST_PASSWORD` | empty | SMTP password |
| `VV_EMAIL_USE_TLS` | `0` | Enable STARTTLS for SMTP |
| `VV_DEFAULT_FROM_EMAIL` | `VulnCult <security@vulncult.com>` | Sender for account email |
| `VV_EMAIL_VERIFICATION_TIMEOUT` | `86400` | Lifetime of an email verification link in seconds |
| `VV_REQUIRE_VERIFIED_EMAIL` | `0` | Require a verified email before creating API keys |
| `VV_PAYMENTS_ENABLED` | `0` | Explicit checkout switch; also requires a Paystack secret and plan codes |
| `VV_PAYSTACK_SECRET_KEY` | empty | Paystack API and webhook secret; checkout stays disabled without it |
| `VV_PAYSTACK_PUBLIC_KEY` | empty | Paystack public key reserved for client-side flows |
| `VV_PAYSTACK_API_BASE` | `https://api.paystack.co` | Paystack API base URL |
| `VV_PAYSTACK_CALLBACK_URL` | `{VV_SITE_URL}/api/payments/paystack/callback` | Redirect after checkout |
| `VV_PAYMENT_EVENT_RETENTION_DAYS` | `365` | Default payload-retention window for pruned payment events |
| `VV_BILLING_GRACE_DAYS` | `3` | Days of Business access after a failed renewal while payment is corrected |
| `VV_ORCHESTRATOR_VERSION` | `2026.10` | Orchestration policy version |
| `VV_REPORT_SCHEMA_VERSION` | `2026.10` | Report schema stamped into saved runs |
| `VV_SERVICE_NAME` | `vulncult.com` | Service name used in health and API metadata |
| `VV_SERVICE_VERSION` | `2.0.0` | Service version used in health and API metadata |

SQLite is the local default. For a production or multi-worker deployment, set
`VV_DATABASE_URL` to a PostgreSQL URL and run `python3 manage.py migrate` before
starting the web process and assessment worker. The `psycopg` driver is included
in `requirements.txt`.

### Paystack checkout

Online subscriptions require all of the following:

1. A Paystack account, API secret and one plan per paid VulnCult plan.
2. The Paystack plan code entered on each `Plan` in **Django admin → Scanner → Plans**.
3. Matching `monthly_price` and `currency` values on the VulnCult plan and the Paystack plan.
4. `VV_PAYMENTS_ENABLED=1`, `VV_PAYSTACK_SECRET_KEY`, and a public `VV_SITE_URL`.
5. The Paystack webhook URL set to `https://your-host/api/payments/paystack`.

Restart the application after setting environment variables. When Paystack is not configured, pricing shows the request-access path and API keys remain locked. Checkout uses Paystack's hosted authorization page; the callback verifies the transaction against the Paystack API before activating entitlements.

If a renewal payment fails, the subscription is marked `past_due` and paid access continues for `VV_BILLING_GRACE_DAYS` days from the end of the paid period. During and after that window, the billing controls remain available so the customer can update payment details, cancel future charges, or delete the account. New checkout is blocked until the outstanding subscription is resolved, preventing duplicate Paystack subscriptions.

Set the allowlist explicitly for a private test range:

```bash
VV_ALLOWED_CIDRS='127.0.0.0/8,::1/128,10.20.30.0/24' \
python3 -m uvicorn server.asgi:application --host 127.0.0.1 --port 8099
```

Do not add public ranges you do not control.

## Modules

See [docs/02-MODULES.md](docs/02-MODULES.md) for all 43 modules and 13 profiles.
The API serves the same catalog at `/api/modules`. Advisory modules include
`cves` and `fixed_versions` from the vulnerability catalog.

## PHP2Shell module

The current catalog covers **CVE-2026-109618** (OOM corruption) and
**CVE-2026-109619** (stale global state):

- Affected upstream range: PHP `5.4.0` through `8.5.11`.
- Fixed branches: `8.2.35`, `8.3.36`, `8.4.27` and `8.5.12`.
- Required checks cover version correlation, SAPI/deployment posture and
  observable session state. Customer scans remain observational.
- `session.upload_progress` and session-ID injection probes run only in the
  opt-in loopback lab. The optional laboratory proof confirms raw session-filename
  storage plus an LFI sink on the bundled loopback target only.

The scanner does not send OOM bombs, memory-corruption payloads, `/proc/self/mem`
writes, handler overwrites or arbitrary commands. The only command execution is a
fixed canary inside the opt-in loopback lab.

Advisory metadata lives in `vulnerabilities/php2shell.json`; the API, report UI
and checks read from that catalog rather than maintaining separate CVE lists.

## Safety model

- **Allowlist, not a blocklist.** Targets must resolve entirely inside
  `VV_ALLOWED_CIDRS`. A hostname that resolves to any blocked address is rejected,
  which also limits DNS-rebinding tricks. External targets are also restricted to
  `VV_ALLOWED_TARGET_PORTS`; loopback lab ports are exempt.
- **Operator target blocklist.** `VV_BLOCKED_TARGETS` rejects matching hostnames,
  subdomains and IP/CIDR ranges before any request is sent.
- **Authorization attestation.** The UI requires confirmation and records a
  timestamped attestation with each report. API and MCP requests reject requests
  without `authorized: true` or an external authorization reference.
- **One same-host redirect.** The HTTP client does not follow redirects. A plain
  HTTP target may be upgraded once to its same-host, same-path HTTPS endpoint;
  redirects to other hosts or paths are not followed.
- **Bounded work.** Timeouts, response-size caps, a per-scan request budget and
  deadline, per-IP rate limits and a concurrency cap apply to every scan.
- **Challenge-aware.** Authentication gates, WAF challenges, rate-limit responses
  and gateway errors are recorded as inconclusive; content checks are skipped
  rather than reported as findings.
- **Free-scan reservation.** A cache-backed guard prevents concurrent free scans
  for the same account or IP. Configure `VV_REDIS_URL` when running multiple
  workers so the guard and quota are shared.
- **Passive by default.** Active checks and safe proof-of-concept templates run
  only in the `active` and `comprehensive` profiles, after the authorization
  attestation, and never change or extract data.
- **Local evidence.** Django stores reports in the deployment database.
- **No public exposure by default.** Bind to loopback and place the service behind
  authenticated TLS termination.

## Verification

```bash
python3 manage.py test scanner
python3 manage.py check
python3 -m py_compile app.py lab.py verifier.py scanner/*.py server/*.py
cd frontend && NODE_OPTIONS=--dns-result-order=ipv4first npm run build
```

The regression suite covers version boundaries, catalog/API metadata, run
retention, mocked verification persistence, SPA asset serving, path traversal,
legal publication, consent gating, same-origin rejection, request limits,
Paystack signatures and idempotency, subscription entitlements, report and
ownership redaction, PDF export gating and deterministic orchestration. The
frontend production build is checked separately; browser-level Playwright smoke
checks are not part of this repository.

## Repository layout

```text
vulncult/
├── manage.py
├── server/                 Django settings, URLs, WSGI/ASGI
├── scanner/                Django app, API, models, services, legal, payments, tests
├── legal/                  Versioned legal and trust Markdown
├── verifier.py             Allowlist, probes, checks, summaries
├── vulnerabilities/        Runtime vulnerability catalog
├── frontend/               React + TypeScript + Vite frontend
├── static/spa/             Production frontend build
├── docs/                   Verification, modules and API access
├── runs/                   Default SQLite database and legacy JSON import source
├── lab.py                  Managed PHP laboratory
├── app.py                  Legacy Flask entry point
└── README.md
```

## Email verification and account recovery

Registration sends a signed verification link built from `VV_SITE_URL`. The link
expires after `VV_EMAIL_VERIFICATION_TIMEOUT` seconds. Signed-in users can resend
it from the account banner. Set `VV_REQUIRE_VERIFIED_EMAIL=1` to require a verified
address before creating API keys.

The sign-in page links to `/reset-password`. Requests return the same response whether or not the address exists, and only active non-staff accounts receive a single-use link built from `VV_SITE_URL`. Development prints messages to the server log; production defaults to SMTP and needs `VV_EMAIL_HOST`, credentials as required, and `VV_DEFAULT_FROM_EMAIL`.

## Background assessments

Signed-in subscribers queue full assessments from the account workspace. The web
process starts a daemon worker by default (`VV_ASSESSMENT_AUTOSTART=1`). For a
durable deployment, set `VV_ASSESSMENT_AUTOSTART=0` and run one or more workers:

```bash
python3 manage.py process_assessment_jobs
```

The worker claims queued jobs, runs the same bounded verification pipeline, saves
the report, and exposes progress through `/api/account/assessments/<id>`. A running
job that loses its process is requeued after `VV_ASSESSMENT_JOB_TIMEOUT`. Jobs are
stored in the configured database, so the web process and one or more workers can
share the queue when PostgreSQL is used.

## Scheduled maintenance

Payment webhook records are kept for reconciliation, but their payloads contain provider PII. Clear old payloads on a schedule while keeping the event rows:

```bash
python3 manage.py prune_payment_events --days 365 --dry-run
python3 manage.py prune_payment_events --days 365
```

`VV_PAYMENT_EVENT_RETENTION_DAYS` sets the default window. The command only clears `payload`; event IDs, status, and timestamps remain for idempotency and audit.

Each saved report is also normalized into `CheckResult` and `Finding` rows for
admin review and future query work. Existing reports can be rebuilt idempotently:

```bash
python3 manage.py backfill_run_details
python3 manage.py backfill_run_details --run <run-id>
```

## Documentation

- [Platform overview](docs/00-OVERVIEW.md)
- [Verification method](docs/01-VERIFICATION.md)
- [Module reference](docs/02-MODULES.md)
- [API reference](docs/03-API.md)
- [API access and plans](docs/04-API-ACCESS.md)
- [Responsible use](docs/05-RESPONSIBLE-USE.md)
- [AI and MCP integration](docs/06-AI-AND-MCP.md)
- [CLI reference](docs/09-CLI.md)

Advisory intelligence is available at `/intelligence`; import and enrichment
commands are documented above and in the Django management command help.

## References

- [CVE-2026-109618](https://www.cve.org/cverecord?id=CVE-2026-109618)
- [CVE-2026-109619](https://www.cve.org/cverecord?id=CVE-2026-109619)
- [PHP advisory GHSA-w8hw-w9fx-j79w](https://github.com/php/php-src/security/advisories/GHSA-w8hw-w9fx-j79w)
- [PHP advisory GHSA-6wmf-4rv5-p3rp](https://github.com/php/php-src/security/advisories/GHSA-6wmf-4rv5-p3rp)
