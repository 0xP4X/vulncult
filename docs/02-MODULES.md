# Module reference

VulnCult includes nine assessment modules. Each runs as part of a profile or can be selected directly through the API.

| Module | ID | Category | Default severity |
| --- | --- | --- | --- |
| Security headers | `headers` | Web | Medium |
| Cookie security | `cookies` | Web | Medium |
| CORS policy | `cors` | Web | High |
| HTTP methods | `methods` | Web | Low |
| Server disclosure | `disclosure` | Web | Low |
| Directory listing | `listing` | Web | Medium |
| TLS & transport | `tls` | Transport | High |
| Sensitive files | `exposure` | Exposure | High |
| PHP2Shell CVEs | `php2shell` | Runtime | Critical |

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

## Transport module

### TLS & transport — `tls`

Evaluates scheme and transport policy:

- HTTPS service
- HSTS on secure endpoint
- Certificate subject, issuer, SANs, expiry
- Negotiated TLS protocol and cipher suite
- Protocol matrix for TLS 1.3, 1.2, 1.1, 1.0; accepting 1.0/1.1 is high severity
- HTTP-to-HTTPS redirect posture

Bounded TLS handshakes only, no HTTP payloads. Plain HTTP targets = high severity (traffic interceptible). Redirect = warning, not failure.

## Exposure module

### Sensitive files — `exposure`

Checks conservative high-signal paths across common stacks:

- Git metadata and configuration
- `.env`, cloud credential files, `.DS_Store`
- Server status and diagnostic pages
- Java `WEB-INF` descriptors, Spring Boot actuator environment data
- Common backup and application configuration paths

Intentionally conservative. A `pass` means those paths were not exposed, not that no sensitive files exist.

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

## Profiles

| Profile | Modules |
| --- | --- |
| `full` | All nine modules |
| `web` | `headers`, `cookies`, `cors`, `methods`, `disclosure`, `listing` |
| `infrastructure` | `tls`, `methods`, `disclosure`, `exposure` |
| `php` | `php2shell` |

Select a profile in the scanner or specify through the API. Unknown module IDs are rejected.

## Safety properties

Every module follows the same rules:

- Bounded request count and timeout
- No exploit payloads against customer targets
- No persistent writes or command execution against customer targets
- Evidence and caveats stored with the result
- Clear `pass`, `warn`, `fail`, or `unknown` status

See [verification method](01-VERIFICATION.md) for result semantics and [API reference](03-API.md) for request fields.
