# Responsible use

VulnCult is a verification tool for systems you own or are explicitly authorized to assess.

## Rules

1. **Get written authorization** before testing any system you do not own. Bug bounty scope is not blanket permission; read the scope.
2. **Keep the scope narrow.** Assess only targets and paths covered by your authorization. Do not assess shared hosting or third-party infrastructure you do not control.
3. **Protect report links and history.** They contain target URLs, response evidence, and version information. Treat as sensitive operational data.
4. **Do not turn the tool into an exploit service.** VulnCult verifies exposure. Scans are passive by default; active checks and safe proof-of-concept templates run only in the `active` and `comprehensive` profiles, after the authorization attestation, and never change or extract data or establish persistence.
5. **Treat advisory metadata as intelligence, not evidence.** A CVE in the catalog does not show a target is affected. Only an implemented check with recorded evidence supports a finding.
6. **Do not import or publish exploit code.** The catalog stores descriptions, CVSS, product ranges, references, and remediation guidance — not weaponized payloads.

## Advisory intelligence

The `/intelligence` catalog combines NVD, OSV (CC BY 4.0), CISA KEV, FIRST EPSS and CVE.org metadata, synced daily. It helps teams prioritize review. It is not a target inventory and does not scan by itself; the `known_vulns` module matches it against versions a scan detected, and those matches are marked possible, not proven.

Catalog metadata alone is never presented as evidence of a vulnerable target. A check result must cite observed evidence.

## Scope enforcement

The scanner checks the target hostname and every resolved address against the approved assessment scope before sending a request. A hostname resolving outside that scope is rejected.

## Data handling

- Assessment records stored in VulnCult service, available through report links.
- Response evidence truncated before storage.
- No scan data sold or sent to advertising/analytics platforms.
- Exported JSON reports handled per your organization's data classification policy.

## Acting on a finding

1. Confirm the finding against cited evidence and caveat.
2. Prioritize by severity and exposure, not scanner score alone.
3. Apply the recommendation in a controlled change window.
4. Re-assess the target after remediation.
5. Keep the original report for the audit trail.

A `pass` means the checked condition was not observed. It does not prove absence of vulnerabilities.

## Disclosure

If you find a vulnerable third-party system, follow the vendor's security policy or a coordinated disclosure process. Do not publish target details or evidence from an unauthorized test.

Report issues in VulnCult itself to security@vulncult.com rather than a public issue tracker.
