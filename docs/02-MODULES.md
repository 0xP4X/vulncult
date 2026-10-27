# Module reference

VulnCult includes nine assessment modules. Each module can run as part of a profile or be selected directly through the API.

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

The finding reports which headers are missing or weak. It does not claim that the application is exploitable solely because a header is absent.

### Cookie security — `cookies`

Inspects `Set-Cookie` attributes on the target response:

- `Secure`
- `HttpOnly`
- `SameSite`

Session-bearing cookies are held to the full attribute baseline. Non-session cookies can still be listed for context with lower-severity guidance.

### CORS policy — `cors`

Sends a controlled cross-origin probe and evaluates:

- Reflected `Origin` values
- Wildcard origins
- Credential-bearing CORS responses

A permissive CORS policy is reported only when the observed response actually reflects the probe origin or allows credentials with a broad origin.

### HTTP methods — `methods`

Reviews advertised methods for risky behavior:

- `OPTIONS` response contents and the advertised `Allow` list
- `TRACE` exposure

The scanner does not submit write or destructive requests.

### Server disclosure — `disclosure`

Identifies banners and version headers that help an attacker fingerprint the stack, including:

- `Server`
- `X-Powered-By`
- Framework-specific headers

Disclosure is usually low severity but can raise the impact of another finding.

### Directory listing — `listing`

Checks the landing page and common upload, file and backup paths for an exposed directory index. A positive result confirms that the directory index is readable; it does not enumerate every file.

## Transport module

### TLS & transport — `tls`

Evaluates the scheme and transport policy:

- Whether the target is served over HTTPS
- Whether HSTS is present on the secure endpoint
- Certificate subject, issuer, SANs and expiry
- Negotiated TLS protocol and cipher suite on the primary handshake
- Protocol matrix for TLS 1.3, 1.2, 1.1 and 1.0; accepting TLS 1.0 or 1.1 is high severity
- HTTP-to-HTTPS redirect posture

The protocol matrix uses bounded TLS handshakes only and sends no HTTP payloads. Plain HTTP targets are reported as high severity because traffic can be intercepted or modified. A redirect is reported as a warning rather than a failure.

## Exposure module

### Sensitive files — `exposure`

Checks a conservative list of high-signal paths across common stacks, including:

- Git metadata and configuration
- `.env`, cloud credential files and `.DS_Store`
- Server status and diagnostic pages
- Java `WEB-INF` descriptors and Spring Boot actuator environment data
- Common backup and application configuration paths

The list is intentionally conservative. A `pass` means those paths were not exposed, not that the target has no sensitive files.

## Runtime module

### PHP2Shell CVEs — `php2shell`

Assesses exposure to the configured PHP advisory set, currently CVE-2026-109618 and CVE-2026-109619, in PHP deployments:

- Runtime version correlation across the affected range `5.4.0` through `8.5.11`
- Branch-specific fixed releases: `8.2.35`, `8.3.36`, `8.4.27` and `8.5.12`
- Server API indicators for mod_php, FPM and CGI-compatible runtimes
- Observable PHP session state on the scanned path
- `session.upload_progress` and session-ID injection behavior, only in the
  opt-in loopback lab

Customer scans remain observational. Active session and upload probes are not
sent to external targets.

PHP2Shell is one module in the catalog. The platform is not limited to this vulnerability class.

Version correlation records the fixed releases, the backport caveat and the residual session-filename plus LFI risk that patching does not remove.

## Profiles

| Profile | Modules |
| --- | --- |
| `full` | All nine modules |
| `web` | `headers`, `cookies`, `cors`, `methods`, `disclosure`, `listing` |
| `infrastructure` | `tls`, `methods`, `disclosure`, `exposure` |
| `php` | `php2shell` |

Select a profile in the scanner or specify one through the API. Unknown module IDs are rejected.

## Safety properties

Every module follows the same rules:

- Bounded request count and timeout
- No exploit payloads against customer targets
- No persistent writes or command execution against customer targets
- Evidence and caveats stored with the result
- Clear `pass`, `warn`, `fail` or `unknown` status

See [verification method](01-VERIFICATION.md) for result semantics and [API reference](03-API.md) for request fields.
