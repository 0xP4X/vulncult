# Security resources

This is a working reference set for interpreting VulnCult reports, reviewing remediation and building evidence-grounded integrations. It is not a substitute for the target owner's standards, legal review or professional judgment.

## Start here

| Resource | Use it for |
| --- | --- |
| [OWASP ASVS](https://owasp.org/www-project-application-security-verification-standard/) | Verification requirements and assurance levels for web applications. |
| [OWASP WSTG](https://owasp.org/www-project-web-security-testing-guide/) | Test objectives and techniques for manual and automated assessment. |
| [OWASP Top 10](https://owasp.org/Top10/) | Risk awareness and communication with engineering teams. |
| [OWASP Cheat Sheet Series](https://cheatsheetseries.owasp.org/) | Practical remediation patterns for headers, cookies, TLS, CORS and session handling. |
| [NIST SP 800-115](https://csrc.nist.gov/pubs/sp/800/115/final) | Technical security testing and assessment planning. |
| [PTES](https://www.pentest-standard.org/) | Engagement scoping, intelligence gathering and reporting structure. |

## Web platform references

| Topic | Reference |
| --- | --- |
| HTTP semantics | [RFC 9110](https://datatracker.ietf.org/doc/html/rfc9110) |
| HTTP headers | [MDN HTTP headers](https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers) |
| Cookies | [RFC 6265](https://datatracker.ietf.org/doc/html/rfc6265) |
| CORS and fetch | [Fetch Standard](https://fetch.spec.whatwg.org/) |
| Content Security Policy | [CSP Level 3](https://www.w3.org/TR/CSP3/) |
| TLS 1.3 | [RFC 8446](https://datatracker.ietf.org/doc/html/rfc8446) |
| security.txt | [RFC 9116](https://datatracker.ietf.org/doc/html/rfc9116) |

## Vulnerability intelligence

| Resource | Use it for |
| --- | --- |
| [NVD](https://nvd.nist.gov/) | CVE metadata, CVSS and affected-product references. |
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | Known-exploited vulnerabilities and remediation due dates. |
| [CWE](https://cwe.mitre.org/) | Weakness classification and root-cause language. |
| [FIRST CVSS](https://www.first.org/cvss/) | Severity scoring and vector interpretation. |
| [FIRST EPSS](https://www.first.org/epss/) | Exploit prediction context; not a replacement for exposure analysis. |

VulnCult imports advisory metadata into its local catalog. A catalog entry is not proof that a target is affected. Use the recorded evidence, version constraints and target owner confirmation.

## MCP and AI integration

| Resource | Use it for |
| --- | --- |
| [MCP specification](https://modelcontextprotocol.io/specification/) | Protocol transports, tools, resources and lifecycle. |
| [MCP Python SDK](https://py.sdk.modelcontextprotocol.io/) | Building and testing a Python MCP server. |
| [Claude Code MCP](https://code.claude.com/docs/en/mcp) | Adding local, project and remote MCP servers. |
| [Claude Code plugins](https://code.claude.com/docs/en/plugins) | Packaging commands, skills and MCP servers. |
| [AI and Orchestration Policy](/legal/ai-policy) | VulnCult's model and automation boundary. |
| [AI and MCP integration](06-AI-AND-MCP.md) | This project's plugin and tool workflow. |

## How this maps to VulnCult

| VulnCult output | Review with |
| --- | --- |
| Header, cookie and CORS findings | OWASP Cheat Sheets; RFC 9110; RFC 6265; Fetch Standard |
| TLS findings | RFC 8446; target's cryptographic standard |
| Disclosure and listing findings | OWASP WSTG; target's information-exposure policy |
| Exposure findings | OWASP WSTG; target owner's file-handling policy |
| Runtime findings | NVD, CISA KEV and the target's patch-management policy |
| Risk ranking | CVSS for severity, EPSS and KEV for exploitation context, plus business impact |
| Coverage gaps | WSTG and ASVS scope review; do not treat a gap as a pass |

## Report review checklist

1. Confirm authorization and target scope.
2. Read the executive summary and risk, then the individual check evidence.
3. Separate confirmed findings from warnings, informational results and incomplete checks.
4. Check module coverage and skipped checks before calling the assessment complete.
5. Confirm the affected version or configuration before assigning a CVE.
6. Choose a remediation that fits the target's architecture, not only the scanner's wording.
7. Re-run the same profile after the change and compare the two reports.
8. Keep the evidence manifest and report identifier with the remediation record.
9. Escalate serious or uncertain findings to a qualified human reviewer.
10. Follow the target owner's disclosure and retention requirements.
