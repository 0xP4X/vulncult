# VulnCult — Functional Requirements

Status: Draft for approval · Date: 2026-12-03 · Owner: VulnCult

This document states what VulnCult must do, for customers anywhere in the world. Every requirement has an ID, a priority, a status and an acceptance test. Plans and designs cite these IDs; a feature not traceable to a requirement here is not in scope.

**Priority:** Must (launch-blocking) · Should (next) · Could (later).
**Status:** Built · Partial (exists, falls short of the requirement) · In progress (on a branch) · Planned (designed, not started) · Proposed (needs a decision) · Out (deliberately not built).

## 1. Product statement

VulnCult is an external security assessment platform for organizations of any size, in any country. It finds what an attacker can see and reach from the internet, says how serious it is with evidence, proves what it found with signed records, and maps the results to the security standards a customer must meet.

**Users:** security and IT teams in small and mid-size companies, fintechs and regulated firms; agencies and consultants assessing several clients; developers running scans in CI; auditors and customers who receive proof.

**Principles (apply to every requirement):**
- P1. Evidence first. A finding states what was observed; a version match or heuristic is never presented as proven.
- P2. Grades reflect proof, not visibility. Seeing software or missing hardening headers does not make a site weak (proven exposures drive the grade).
- P3. Authorized targets only. Every scan carries an authorization attestation; continuous and active testing require proven ownership.
- P4. Customer data stays private. No target data is sent to third parties at scan time.
- P5. Global by default. No country, regulator, currency or language is assumed; local frameworks are options, never defaults.

## 2. Globalization (applies across the product)

| ID | Requirement | Pri | Status | Acceptance |
|---|---|---|---|---|
| GLB-1 | No page, report, email, document or default names a specific country or regulator unless the customer chose that framework. | Must | Partial | The compliance page shows only the framework the customer selected, and a new account sees no country-specific text anywhere. |
| GLB-2 | Prices are shown and charged in the customer's currency from a supported set (at least USD, EUR, GBP; local currencies where the payment provider supports them). | Must | Partial | Checkout charges the plan's single configured currency through Paystack only. A customer billed in EUR sees EUR prices and pays by card. |
| GLB-3 | A global card payment provider is supported (e.g. Stripe) alongside regional ones (Paystack). | Must | Proposed | A customer in any supported country can subscribe, upgrade, cancel and get receipts. |
| GLB-4 | Dates, times and numbers display in the viewer's locale and time zone; stored times are UTC. | Should | Partial | A user in Tokyo sees schedule times in JST. |
| GLB-5 | The interface and reports can be translated; English is the default. | Could | Proposed | Strings are externalized; adding French needs no code change. |
| GLB-6 | Legal documents (terms, privacy, DPA, subprocessors) cover international customers, including GDPR terms and international data transfers. | Must | Partial | A customer in the EU can sign a DPA; privacy notice lists transfer safeguards. |
| GLB-7 | Scans can originate from a region near the target, and customers can allowlist published scanner IPs. | Should | Proposed | Docs list static egress IPs; a scan of an EU target can run from an EU region. |

## 3. Accounts, organizations and access

| ID | Requirement | Pri | Status | Acceptance |
|---|---|---|---|---|
| ACC-1 | Sign up, verify email, sign in, reset password, delete account. | Must | Built | Covered by existing tests and flows. |
| ACC-2 | Organizations with roles owner, admin, member, viewer; invitations; switching; transfer of ownership. | Must | Built | Role matrix enforced on every endpoint. |
| ACC-3 | SSO (OIDC/SAML) for organizations on the top plan. | Should | Partial | An org admin configures SSO and members sign in through it. |
| ACC-4 | Multi-factor authentication for password sign-in. | Must | Proposed | A user enables TOTP; sign-in then requires it. |
| ACC-5 | Audit log of security-relevant actions per user and organization, exportable. | Must | Built | Every mutation on programmes, keys, members, assets writes an entry. |
| ACC-6 | API keys with scopes (assess, reports), monthly quota, revocation. | Must | Built | A revoked key gets 401; quota exhaustion gets 429 with headers. |
| ACC-7 | Agency mode: one organization manages several client workspaces with separate assets, reports and billing visibility. | Should | Proposed | An agency user switches between clients without cross-client data. |

## 4. Targets, authorization and scope

| ID | Requirement | Pri | Status | Acceptance |
|---|---|---|---|---|
| TGT-1 | Every scan records an authorization attestation and reference; scans without one are refused except for loopback. | Must | Built | API and UI refuse a public target without attestation. |
| TGT-2 | Domain ownership verification by DNS TXT or well-known file, re-checked before every scheduled scan. | Must | Built | A removed TXT record pauses scans after a definite failure; network errors retry. |
| TGT-3 | Public scope refuses private, loopback and link-local addresses, including via DNS rebinding. | Must | Built | A hostname resolving to 10.0.0.5 is refused. |
| TGT-4 | Asset inventory: hosts and URLs, tags, owner, last scan, grade. | Must | Built | Assets list shows each site's latest grade. |
| TGT-5 | Asset discovery from DNS and certificate transparency, suggested for the customer to add (never scanned automatically). | Should | Planned (CVE phase 2) | New subdomains appear as suggestions; nothing is scanned until added and authorized. |
| TGT-6 | Active and exploit-proof checks run only on targets whose ownership is verified or explicitly attested for that run. | Must | Partial | An active profile on an unverified, unattested target is refused. |

## 5. Scanning

### 5.1 Engine and operations

| ID | Requirement | Pri | Status | Acceptance |
|---|---|---|---|---|
| SCN-1 | Profiles group modules (free, web, transport, exposure, email, edge, infrastructure, network, active, ai_code, full, comprehensive). | Must | Built | Each profile runs exactly its modules. |
| SCN-2 | Each scan has a request budget and deadline; it never exceeds them. | Must | Built | Budget exhaustion is reported, not silent. |
| SCN-3 | A scan states what it could not test (WAF challenge, redirect elsewhere, access control, unreachable) and does not grade what it could not see. | Must | Built | A scan hitting a challenge page shows "not gradable" with the reason. |
| SCN-4 | Scheduled scans (daily, weekly, monthly) run reliably in production. | Must | Built | A schedule due at 09:00 produces a report within its poll interval; production runs a worker process. |
| SCN-5 | Authenticated scans with cookies, headers, basic auth or bearer token. | Must | Built | A page behind a session cookie is assessed. |
| SCN-6 | Authenticated scans by recorded login (form login with credentials stored encrypted, session re-established per scan). | Should | Proposed | A scan logs in with stored credentials and reports pages behind login. |
| SCN-7 | Crawling: discover pages and parameters to test, within scope and budget. | Should | Proposed | A site with 50 linked pages has them listed in the report coverage. |
| SCN-8 | Scan queue with concurrency limits per plan and cancellation. | Must | Built | Cancel stops a running scan. |

### 5.2 Web application (DAST)

| ID | Requirement | Pri | Status | Acceptance |
|---|---|---|---|---|
| WEB-1 | Security headers, cookies, CORS, methods, clickjacking, CSP, mixed content, SRI, cache control, disclosure, directory listing, sensitive files, robots, security.txt. | Must | Built | Each module has a check with evidence and remediation. |
| WEB-2 | Injection detection: SQL injection, reflected XSS, path traversal, SSRF, command injection — safe, non-destructive probes. | Must | Partial | Basic probes exist; requirement: per-parameter testing on crawled inputs with confidence levels. |
| WEB-3 | Stored and DOM-based XSS detection. | Should | Proposed | A stored payload marker is detected on a later page load. |
| WEB-4 | Open redirect detection without following to third parties. | Should | Planned (CVE phase 2) | A redirect to a marker host is reported from the Location header. |
| WEB-5 | OWASP Top 10 coverage map in the report. | Should | Partial | The report shows which Top 10 categories were tested. |

### 5.3 API security

| ID | Requirement | Pri | Status | Acceptance |
|---|---|---|---|---|
| API-1 | Discover API descriptions (OpenAPI/Swagger) and exposed endpoints. | Must | Partial | A public `openapi.json` is found and listed. |
| API-2 | Import an OpenAPI file or Postman collection and test each operation (auth, injection, mass assignment, rate limiting) safely. | Should | Proposed | Uploading a spec yields per-endpoint results. |
| API-3 | GraphQL: introspection exposure, field suggestions, batching/depth limits — no mutations. | Should | Planned (CVE phase 2) | An introspection-enabled endpoint is reported. |

### 5.4 Network and infrastructure

| ID | Requirement | Pri | Status | Acceptance |
|---|---|---|---|---|
| NET-1 | Port scan and service/version detection on the authorized host. | Must | Partial | Open ports and service banners listed. |
| NET-2 | Service versions matched to known CVEs (with KEV and EPSS). | Must | Partial — HTTP and gateway versions are matched; non-HTTP service banners (SSH, FTP, databases) are not yet matched, and the `network` profile does not include `known_vulns`. | `vuln_*` checks list ranked CVEs for detected services. |
| NET-3 | TLS: protocols, ciphers, certificate chain and expiry, HSTS. | Must | Built | Weak protocol is reported with evidence. |
| NET-4 | DNS and email: SPF, DKIM, DMARC, DNSSEC, zone transfer, subdomain enumeration. | Must | Partial | Missing DMARC reported; DNSSEC Proposed. |
| NET-5 | Edge and VPN gateway detection (Fortinet, Palo Alto, Citrix, Ivanti, F5, SonicWall, Cisco) with known-exploited CVE matching. | Must | Partial — Fortinet, Palo Alto, Citrix and Ivanti gateways are fingerprinted and matched; F5 BIG-IP, SonicWall and Cisco ASA are in the product registry but have no fingerprint rule yet, so they are not detected. | A FortiGate login page is identified and matched. |

### 5.5 CMS and platforms

| ID | Requirement | Pri | Status | Acceptance |
|---|---|---|---|---|
| CMS-1 | WordPress: core, plugin and theme versions, matched to known vulnerabilities; user enumeration and xmlrpc exposure. | Must | Planned (CVE phase 2) | A vulnerable plugin version is reported with its CVE. |
| CMS-2 | Drupal and Joomla: version and module detection with CVE matching. | Should | Built (core) / Planned (modules) | Drupal core version matched. |
| CMS-3 | Exposed admin panels (wp-admin, phpMyAdmin, cPanel, Jenkins, Grafana, Kibana) — login pages only, no credential attempts. | Must | Planned (CVE phase 2) | An exposed phpMyAdmin is reported. |

### 5.6 Cloud

| ID | Requirement | Pri | Status | Acceptance |
|---|---|---|---|---|
| CLD-1 | Cloud storage exposure referenced by the customer's own site (S3, GCS, Azure Blob) — anonymous listing only. | Should | Planned (CVE phase 2) | A publicly listable bucket used by the site is reported. |
| CLD-2 | Cloud configuration review (AWS, Azure, GCP) using a customer-granted read-only role: public resources, IAM risks, logging, encryption. | Could | Proposed | Connecting an AWS read-only role yields misconfiguration findings mapped to CIS benchmarks. |

## 6. Vulnerability intelligence

| ID | Requirement | Pri | Status | Acceptance |
|---|---|---|---|---|
| CVE-1 | A local vulnerability catalogue refreshed daily from NVD, OSV, CISA KEV and EPSS, scoped to products VulnCult can detect. | Must | Built | The catalogue's last sync is under 24 hours old; a failing feed does not stop the others. |
| CVE-2 | Every scan matches detected software versions to CVEs offline, ranked by known exploitation then EPSS, marked as possible (not proven). | Must | Built | A scan of Apache 2.4.49 lists CVE-2021-41773 first, marked KEV. |
| CVE-3 | Exposure alerts: when a CVE becomes known-exploited, customers whose latest scan of a site matched it are told the same day (email, webhook, dashboard). | Must | Built | One alert per site and CVE, never repeated. |
| CVE-4 | Searchable advisory catalogue with severity, KEV, EPSS, affected and fixed versions, and "your sites that may be affected". | Must | Built — CVSS for advisories outside detectable products is being filled by a daily NVD enrichment step (in progress on this branch). | Searching "openssl" lists advisories; signed-in users see their affected sites. |
| CVE-5 | Data-source attribution (OSV, FIRST EPSS) shown on advisory pages and docs. | Must | Built | Attribution visible on every advisory page. |

## 7. Proof of exploitability

| ID | Requirement | Pri | Status | Acceptance |
|---|---|---|---|---|
| EXP-1 | Safe proof-of-concept templates for known-exploited web CVEs, each linked to its advisory and classed passive, active-safe or lab-only. | Should | Planned (CVE phase 3) | A template match marks the finding confirmed with evidence; lab-only templates never run on public targets. |
| EXP-2 | Proof templates run only on verified or attested targets, only for products the scan detected, and never change or extract customer data. | Must | Planned | Requests are read-only; evidence contains a marker, not data. |

## 8. Grading and reporting

| ID | Requirement | Pri | Status | Acceptance |
|---|---|---|---|---|
| GRD-1 | An A–F grade and 0–100 score driven by proven exposures; hardening gaps capped; unproven exposures cannot pull below C; version matches never change the grade. | Must | Built (v3) | A site showing only banners and missing headers is not graded below B. |
| GRD-2 | No grade when the scan could not see enough, with the reason. | Must | Built | A WAF challenge gives "not gradable". |
| REP-1 | Web report with findings, evidence, remediation, coverage and limitations. | Must | Built | — |
| REP-2 | PDF report and machine-readable JSON; SARIF for code scans. | Must | Built | — |
| REP-3 | Review brief (why, fix, verify) and change review between two scans (fixed, new, unchanged). | Must | Built | — |
| REP-4 | White-label PDF for agencies (their logo and name). | Should | Proposed | An agency's PDF shows its branding. |
| REP-5 | Portfolio view: every site's grade, score history and trend. | Must | Built (CLI, MCP) / Partial (web) | The web dashboard shows the same portfolio as `vulncult status`. |

## 9. Proof and trust

| ID | Requirement | Pri | Status | Acceptance |
|---|---|---|---|---|
| PRF-1 | Every saved assessment is signed into a hash-chained, checkpointed ledger (Ed25519). | Must | Built | — |
| PRF-2 | Public proof links and offline receipt verification (CLI, script, web page). | Must | Built | A tampered receipt fails verification. |

## 10. Compliance

| ID | Requirement | Pri | Status | Acceptance |
|---|---|---|---|---|
| CMP-1 | Compliance is framework-neutral: an organization picks one or more frameworks; none is assumed. | Must | Partial | No framework is built in yet and the compliance page is hidden; once frameworks exist the page shows the selected frameworks. |
| CMP-2 | Built-in frameworks for international use: PCI DSS v4.0 (external vulnerability scanning, 11.3.2), ISO/IEC 27001:2022 (A.8.8 technical vulnerabilities), SOC 2 (CC7.1), NIST CSF 2.0 (ID.RA, DE.CM), CIS Controls v8 (7), EU NIS2 and DORA (testing). | Must (first three) / Should (rest) | Proposed | Each framework lists its requirements, what VulnCult evidences, and what the customer records. |
| CMP-3 | Coverage matrix per framework: evidenced by VulnCult (current, due soon, overdue, no scan), partly evidenced, or the customer's register. Nothing manual or a full penetration test is ever shown as automated. | Must | Partial (engine built; no frameworks yet) | — |
| CMP-4 | Register entries with owner, status, notes, approval and review dates. | Must | Built | — |
| CMP-5 | Examiner / auditor pack: signed, per framework, with evidence links and the provider's details. | Should | Planned (Autopilot phase 2+) | An auditor opens the pack and verifies every report in it. |
| CMP-6 | One assessment can serve several frameworks at once without re-scanning. | Must | Proposed | A monthly scan counts as evidence for PCI DSS and ISO 27001 simultaneously. |

## 11. Notifications and integrations

| ID | Requirement | Pri | Status | Acceptance |
|---|---|---|---|---|
| INT-1 | REST API v1 with scoped keys: scan, runs, report, brief, compare, receipts, proof sharing, compliance, usage. | Must | Built | — |
| INT-2 | Webhooks for assessment completed/failed, findings, quota and vulnerability alerts, signed and retried. | Must | Built / In progress (alerts) | — |
| INT-3 | CLI with grades, portfolio, history, diff, proof, verification, compliance, CI gates (`--fail-on`). | Must | Built | — |
| INT-4 | MCP server (local and hosted) and a Claude Code plugin exposing the same features. | Must | Built | — |
| INT-5 | Ticketing and chat: Jira, GitHub Issues, Slack, Microsoft Teams. | Should | Proposed | A new high finding opens a ticket and posts to a channel. |
| INT-6 | CI templates (GitHub Actions, GitLab CI) using the CLI gate. | Should | Proposed | A pipeline fails when the grade drops below the configured level. |

## 12. Plans, billing and administration

| ID | Requirement | Pri | Status | Acceptance |
|---|---|---|---|---|
| BIL-1 | Plans with entitlements (free preview, paid full report, enterprise features) enforced on every surface. | Must | Built | Free users see the documented preview only. |
| BIL-2 | Subscriptions in the customer's currency through a global provider (see GLB-2, GLB-3). | Must | Proposed | — |
| ADM-1 | Admin dashboards for users, organizations, subscriptions, scans, catalogue sync and worker health, with time ranges. | Must | Built / In progress (catalogue, worker) | — |

## 13. Non-functional requirements

| ID | Requirement | Pri | Status |
|---|---|---|---|
| NFR-1 | Availability 99.5% monthly for the web app and API; scheduled scans fire within 5 minutes of due time. | Must | Partial |
| NFR-2 | A standard web scan finishes within 3 minutes; API p95 under 500 ms for reads. | Should | Partial |
| NFR-3 | Data encrypted in transit and at rest; secrets never logged; least-privilege keys. | Must | Built |
| NFR-4 | Scanner never sends target data to third parties during a scan; feeds are downloaded, not queried per target. | Must | Built / In progress |
| NFR-5 | Every release passes the full automated suite; production changes are verified in a browser. | Must | Built |
| NFR-6 | Personal data handling compliant with GDPR and comparable laws; data export and deletion on request. | Must | Partial |
| NFR-7 | Every table that grows without bound has a retention window, enforced by a daily batched clean-up in the worker (`scanner/retention.py`, `manage.py prune_data --dry-run`); windows are configurable with `VV_RETENTION_<RULE>_DAYS` and match the privacy policy. Account reports, ledgered runs, billing and consent records are never removed automatically. | Must | Built |

## 14. Out of scope

- Password auditing and credential attacks against customer or third-party systems.
- Destructive testing, denial-of-service, or exploitation beyond a harmless proof marker.
- Internal-network scanning agents (may be reconsidered later as a separate product).
- Automatic remediation of customer systems.

## 15. Decisions needed

1. **Payments:** add Stripe (or another global provider) for card payments in USD/EUR/GBP, keeping Paystack for Africa? (GLB-2, GLB-3, BIL-2)
2. **First global frameworks:** confirm PCI DSS, ISO 27001 and SOC 2 as the first three after making compliance framework-neutral. (CMP-1, CMP-2)
3. **Recorded-login scans and crawling:** build them next, before cloud configuration review? (SCN-6, SCN-7, CLD-2)
4. **Scanner regions:** add EU and US scan regions with published egress IPs? (GLB-7)
5. **Licensing:** active proof-of-concept testing is a regulated service in some countries; decide per market whether self-serve is allowed or licensed engagements only. (EXP-1)
