# Module reference

VulnCult includes 43 assessment modules across web policy, transport, exposure, edge, email, runtime, network, active testing, AI-generated-code risks and known vulnerabilities. Each runs as part of a profile or can be selected directly through the API.

| Module | ID | Category | Default severity |
| --- | --- | --- | --- |
| Security headers | `headers` | Web | Medium |
| Cookie security | `cookies` | Web | Medium |
| Cookie deep analysis | `cookies_deep` | Web | Medium |
| CORS policy | `cors` | Web | High |
| CORS deep analysis | `cors_deep` | Web | High |
| HTTP methods | `methods` | Web | Low |
| HTTP methods (deep) | `methods_deep` | Web | Medium |
| Server disclosure | `disclosure` | Web | Low |
| Technology fingerprint | `tech_fingerprint` | Web | Low |
| Directory listing | `listing` | Web | Medium |
| Information leakage | `infoleak` | Web | Medium |
| Mixed content | `mixed_content` | Web | Medium |
| CSP deep analysis | `csp_deep` | Web | Medium |
| Clickjacking | `clickjacking` | Web | Medium |
| Subresource integrity | `subresource` | Web | Medium |
| JavaScript dependencies | `js_deps` | Web | Info |
| Cache control | `cache_headers` | Web | Low |
| TLS & transport | `tls` | Transport | High |
| HSTS preload eligibility | `hsts_preload` | Transport | Low |
| Redirect chain | `redirects` | Transport | Medium |
| Sensitive files | `exposure` | Exposure | High |
| security.txt | `securitytxt` | Exposure | Low |
| robots.txt & sitemap | `robots` | Exposure | Low |
| API discovery | `api_discovery` | Exposure | Medium |
| CDN & WAF hints | `cdn_waf` | Edge | Info |
| Email authentication | `email_auth` | Email | Medium |
| PHP2Shell CVEs | `php2shell` | Runtime | Critical |
| Port scanning | `port_scan` | Network | High |
| Service detection | `service_detection` | Network | High |
| OS fingerprinting | `os_fingerprint` | Network | Medium |
| DNS enumeration | `dns_enumeration` | Network | Medium |
| Active exploit verification | `active_exploits` | Active | Critical |
| Web vulnerability scanning | `web_vulns` | Active | Critical |
| Exposed credentials | `secrets_exposure` | AI code | Critical |
| Weak authentication patterns | `insecure_auth_patterns` | AI code | High |
| Prototype pollution | `prototype_pollution` | AI code | High |
| DOM clobbering | `dom_clobbering` | AI code | Medium |
| JWT weaknesses | `jwt_issues` | AI code | High |
| AI feature surface | `ai_feature_risks` | AI code | High |
| Dependency manifests | `supply_chain_risks` | AI code | Medium |
| Browser-only validation | `client_side_validation` | AI code | Medium |
| Weak cryptography | `crypto_weaknesses` | AI code | High |
| Known vulnerabilities | `known_vulns` | Vulnerabilities | High |

## Web modules

### Security headers — `headers`

Audits the response policy baseline:

- Content-Security-Policy
- Strict-Transport-Security
- X-Frame-Options
- X-Content-Type-Options
- Referrer-Policy
- Permissions-Policy

Reports which headers are missing or weak. Does not claim exploitability solely from absent headers.

### Cookie security — `cookies`

Inspects `Set-Cookie` attributes:

- `Secure`
- `HttpOnly`
- `SameSite`

Session cookies held to full baseline. Non-session cookies listed for context with lower-severity guidance.

### CORS policy — `cors`

Sends a controlled cross-origin probe and evaluates:

- Reflected `Origin` values
- Wildcard origins
- Credential-bearing CORS responses

Permissive CORS reported only when the response actually reflects the probe origin or allows credentials with a broad origin.

### HTTP methods — `methods`

Reviews advertised methods for risky behavior:

- `OPTIONS` response contents and `Allow` list
- `TRACE` exposure

No write or destructive requests submitted.

### Server disclosure — `disclosure`

Identifies banners and version headers that help fingerprint the stack:

- `Server`
- `X-Powered-By`
- Framework-specific headers

Usually low severity but can raise impact of another finding.

### Directory listing — `listing`

Checks landing page and common upload, file, and backup paths for exposed directory index. Positive result confirms readable index; does not enumerate every file.

### Cookie deep analysis — `cookies_deep`

Goes beyond the baseline flags to inspect:

- `__Host-` and `__Secure-` cookie prefixes
- Domain and path scope
- Expiration
- Cross-site leakage

### CORS deep analysis — `cors_deep`

Extends the CORS probe to:

- `null` origin handling
- Preflight responses
- Credential-bearing origin reflection

### HTTP methods (deep) — `methods_deep`

Probes a wider method set and checks that `Allow` and `Access-Control-Allow-Methods` headers are consistent with observed behavior.

### Technology fingerprint — `tech_fingerprint`

Identifies frameworks, CMS platforms and libraries from headers, cookies and body markers.

### Information leakage — `infoleak`

Detects:

- Published source maps
- Revealing HTML comments
- Debug output
- Verbose error messages

### Mixed content — `mixed_content`

Detects HTTP subresources referenced from an HTTPS page.

### CSP deep analysis — `csp_deep`

Analyzes Content-Security-Policy directives for bypasses, missing defaults and unsafe sources.

### Clickjacking — `clickjacking`

Checks `frame-ancestors` and `X-Frame-Options` for framing protection.

### Subresource integrity — `subresource`

Verifies `integrity` attributes on externally loaded scripts and stylesheets.

### JavaScript dependencies — `js_deps`

Passively inventories client-side scripts and known library versions. Informational.

### Cache control — `cache_headers`

Detects sensitive responses that shared or browser caches may store.

## Transport modules

### TLS & transport — `tls`

Evaluates scheme and transport policy:

- HTTPS service
- HSTS on secure endpoint
- Certificate subject, issuer, SANs, expiry
- Negotiated TLS protocol and cipher suite
- Protocol matrix for TLS 1.3, 1.2, 1.1, 1.0; accepting 1.0/1.1 is high severity
- HTTP-to-HTTPS redirect posture

Bounded TLS handshakes only, no HTTP payloads. Plain HTTP targets = high severity (traffic interceptible). Redirect = warning, not failure.

### HSTS preload eligibility — `hsts_preload`

Checks whether the HSTS policy meets browser preload-list requirements.

### Redirect chain — `redirects`

Reviews redirect chains for open redirects, protocol downgrades and loops.

## Exposure modules

### Sensitive files — `exposure`

Checks conservative high-signal paths across common stacks:

- Git metadata and configuration
- `.env`, cloud credential files, `.DS_Store`
- Server status and diagnostic pages
- Java `WEB-INF` descriptors, Spring Boot actuator environment data
- Common backup and application configuration paths

Intentionally conservative. A `pass` means those paths were not exposed, not that no sensitive files exist.

### security.txt — `securitytxt`

Validates RFC 9116 `security.txt` presence, required fields and expiry.

### robots.txt & sitemap — `robots`

Parses `robots.txt` for disallowed paths and referenced sitemaps.

### API discovery — `api_discovery`

Looks for OpenAPI/Swagger documents, GraphQL endpoints and well-known API metadata.

## Edge module

### CDN & WAF hints — `cdn_waf`

Identifies CDN, reverse proxy and WAF providers from response headers. Informational.

## Email module

### Email authentication — `email_auth`

Checks SPF, DKIM and DMARC DNS records for the target domain.

## Runtime module

### PHP2Shell CVEs — `php2shell`

Assesses exposure to PHP advisory set (CVE-2026-109618, CVE-2026-109619):

- Runtime version correlation across `5.4.0` through `8.5.11`
- Branch-specific fixed releases: `8.2.35`, `8.3.36`, `8.4.27`, `8.5.12`
- Server API indicators for mod_php, FPM, CGI-compatible runtimes
- Observable PHP session state on scanned path
- `session.upload_progress` and session-ID injection (opt-in loopback lab only)

Customer scans remain observational. Active session/upload probes not sent to external targets.

Version correlation records fixed releases, backport caveat, and residual session-filename plus LFI risk that patching does not remove.

## Network modules

### Port scanning — `port_scan`

Connect-scans 38 common service ports (FTP, SSH, Telnet, SMTP, databases, remote desktop, Redis, the Docker API, Elasticsearch and others) on the address that passed the scope check, and flags risky services exposed to the internet.

### Service detection — `service_detection`

Identifies service versions, TLS certificates and HTTP titles on open ports.

### OS fingerprinting — `os_fingerprint`

Infers the operating system family from TCP/IP stack behaviour.

### DNS enumeration — `dns_enumeration`

Enumerates DNS records (A, AAAA, MX, NS, TXT, CNAME), checks whether zone transfer is allowed and looks for subdomains.

## Active modules

### Active exploit verification — `active_exploits`

Runs safe proof-of-concept templates to confirm exploitability.

### Web vulnerability scanning — `web_vulns`

Sends non-destructive probes for SQL injection, XSS, path traversal, SSRF and remote code execution.

Active modules run only in the `active` and `comprehensive` profiles, after the authorization attestation. Their probes never change or extract data. Run them only where you have permission for active testing.

## AI-generated code modules

Checks for risks common in front-end code produced with AI assistants. They inspect the files and JavaScript the site already serves to the browser.

| Module | What it looks for |
| --- | --- |
| `secrets_exposure` | API keys, tokens and private keys in files the browser can fetch. |
| `insecure_auth_patterns` | Tokens kept in browser storage, unprotected auth cookies, missing rate limiting. |
| `prototype_pollution` | Prototype-pollution sinks in the JavaScript bundles the site ships. |
| `dom_clobbering` | Element names that shadow built-in browser globals. |
| `jwt_issues` | Exposed JSON Web Tokens using the `none` algorithm or lacking an expiry. |
| `ai_feature_risks` | Exposed model endpoints and system prompts leaked to the client. |
| `supply_chain_risks` | Publicly downloadable dependency manifests and risky patterns in them. |
| `client_side_validation` | Forms whose only visible validation runs in the browser. |
| `crypto_weaknesses` | Broken primitives such as MD5, SHA-1, RC4 and DES in shipped code. |

## Vulnerabilities module

### Known vulnerabilities — `known_vulns`

Matches the software versions a scan detected against a vulnerability catalogue, offline:

- `software_inventory` (info) lists each product and version found, where it was seen (a response header, page markup or an asset URL) and a confidence: high, medium or low
- One `vuln_<product>` check (warn) per product whose detected version falls in a known affected range, with up to 20 CVEs ranked by active exploitation: CISA Known Exploited Vulnerabilities (KEV) first, then EPSS exploit probability, then CVSS
- Each match records the fixed version, a recommended upgrade target, how many matched CVEs are on KEV and when the catalogue was last synced; a catalogue older than three days is flagged as stale

Matches are version-based, not proven: a distribution may backport fixes without changing the version number, so low-confidence versions are marked uncertain. A match never counts as a confirmed finding. The catalogue combines OSV (CC BY 4.0), the NVD, CISA KEV and FIRST EPSS, and is synced daily; matching makes no extra requests to the target.

Accounts with the full report get an alert when a CVE matching a site's detected software is newly added to KEV or reaches a high EPSS score, and each advisory page lists the user's sites that may be affected.

## Profiles

| Profile | Modules |
| --- | --- |
| `free` | `headers`, `cookies` |
| `full` | Every module in the catalog (43) |
| `web` | `headers`, `cookies`, `cookies_deep`, `cors`, `cors_deep`, `methods`, `methods_deep`, `disclosure`, `tech_fingerprint`, `listing`, `securitytxt`, `robots`, `api_discovery`, `infoleak`, `mixed_content`, `csp_deep`, `clickjacking`, `subresource`, `js_deps`, `cache_headers`, `known_vulns` |
| `transport` | `tls`, `hsts_preload`, `redirects` |
| `exposure` | `exposure`, `securitytxt`, `robots`, `api_discovery`, `infoleak`, `mixed_content` |
| `email` | `email_auth` |
| `edge` | `cdn_waf` |
| `infrastructure` | `tls`, `methods`, `disclosure`, `exposure`, `cdn_waf`, `known_vulns` |
| `php` | `php2shell` |
| `network` | `port_scan`, `service_detection`, `os_fingerprint`, `dns_enumeration` |
| `ai_code` | `secrets_exposure`, `insecure_auth_patterns`, `prototype_pollution`, `dom_clobbering`, `jwt_issues`, `ai_feature_risks`, `supply_chain_risks`, `client_side_validation`, `crypto_weaknesses` |
| `active` | `active_exploits`, `web_vulns`, `port_scan`, `service_detection` |
| `comprehensive` | Every module in the catalog |

Select a profile in the scanner or specify through the API. Unknown module IDs are rejected.

## Safety properties

Every module follows the same rules:

- Bounded request count and timeout
- Passive and observational by default; the `active_exploits` and `web_vulns` modules (profiles `active` and `comprehensive`) send safe, non-destructive probes and proof-of-concept templates only after the authorization attestation
- No persistent writes or command execution against customer targets
- Evidence and caveats stored with the result
- Clear `pass`, `warn`, `fail`, or `unknown` status

See [verification method](01-VERIFICATION.md) for result semantics and [API reference](03-API.md) for request fields.
