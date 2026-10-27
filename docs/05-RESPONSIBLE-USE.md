# Responsible use

VulnCult is a verification tool for systems you own or are explicitly authorized to assess.

## Rules

1. **Get written authorization** before testing any system you do not own. A bug bounty scope is not blanket permission; read the scope.
2. **Keep the scope narrow.** Assess only the targets and paths covered by your authorization. Do not assess shared hosting or third-party infrastructure you do not control.
3. **Protect report links and history.** They contain target URLs, response evidence and version information. Treat both as sensitive operational data.
4. **Do not turn the tool into an exploit service.** VulnCult verifies exposure; it does not provide exploitation or persistence capability.
5. **Treat advisory metadata as intelligence, not evidence.** A CVE in the catalog does not show that a target is affected. Only an implemented check with recorded evidence supports a finding.
6. **Do not import or publish exploit code.** The catalog stores descriptions, CVSS, product ranges, references and remediation guidance. It does not store weaponized payloads.

## Advisory intelligence

The `/intelligence` catalog aggregates CISA KEV, NVD and CVE.org metadata. It helps teams prioritize review and build version-correlation checks. It is not a target inventory and does not scan anything by itself.

Catalog metadata alone is never presented as evidence of a vulnerable target. A check result must cite the observed evidence.

## Scope enforcement

The scanner checks the target hostname and every resolved address against the approved assessment scope before sending a request. A hostname that resolves outside that scope is rejected.

## Data handling

- Assessment records are stored in the VulnCult service and remain available through their report links.
- Response evidence is truncated before storage.
- No scan data is sold or sent to advertising or analytics platforms.
- Exported JSON reports should be handled according to your organization's data classification policy.

## Acting on a finding

1. Confirm the finding against the cited evidence and caveat.
2. Prioritize by severity and exposure, not by scanner score alone.
3. Apply the recommendation in a controlled change window.
4. Re-assess the target after remediation.
5. Keep the original report for the audit trail.

A `pass` result means the checked condition was not observed. It does not prove the absence of vulnerabilities.

## Disclosure

If you find a vulnerable third-party system, follow the vendor's security policy or a coordinated disclosure process. Do not publish target details or evidence from an unauthorized test.

Report issues in VulnCult itself to security@vulncult.com rather than a public issue tracker.
