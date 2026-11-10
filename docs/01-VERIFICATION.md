# Verification method

VulnCult is built around evidence. Every check records what it observed, confidence level, and what the result does not prove.

## Evidence model

| Status | Meaning |
| --- | --- |
| `pass` | The checked condition was not observed. |
| `info` | Context collected; no failure implied. |
| `warn` | Weakness or risky configuration observed. |
| `fail` | Clear exposure matching the check observed. |
| `confirmed` | Controlled validation produced direct evidence. |
| `unknown` | Check could not complete (target unreachable or unexpected response). |

Each result includes severity, summary, observed evidence, recommendation, and duration. The report preserves the evidence supporting the status.

Authentication gates, WAF challenges, rate-limit responses, and gateway errors are treated as inconclusive. Content checks are skipped rather than reported as missing protections or exposures.

## Profiles

Profiles group checks by assessment goal:

| Profile | Focus |
| --- | --- |
| `full` | All available modules. |
| `free` | Headers and cookies only; one limited scan per 24 hours. |
| `web` | Web policy: headers, cookies, CORS, methods, disclosure, listing. |
| `infrastructure` | Transport, methods, disclosure, sensitive-file exposure. |
| `php` | PHP runtime and PHP2Shell exposure. |

Individual modules can be selected through the API.

## Confidence and caveats

A remote assessment sees only what the target exposes to an unauthenticated request. It cannot prove absence of a vulnerability, inspect server internals, or understand application-specific authorization rules. Version correlation identifies a potentially affected runtime; it does not by itself prove exploitability.

The report records caveats next to the result. A `pass` means the condition was not observed at assessment time. It is not a guarantee.

## Deterministic orchestration

The report includes a deterministic plan grouping next actions by priority, listing coverage gaps, and recording an evidence manifest. The plan is generated from observed results. No generative model invents findings or changes a status.

## Re-assessment

Run the same profile after remediation and compare evidence with the original report. Keep the original for the audit trail. Treat target or dependency changes as reasons to re-assess.
