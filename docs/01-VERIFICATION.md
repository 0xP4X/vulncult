# Verification method

VulnCult is built around evidence. Every check records what it observed, how confident the result is and what the result does not prove.

## Evidence model

| Status | Meaning |
| --- | --- |
| `pass` | The checked condition was not observed. |
| `info` | Context was collected; no failure is implied. |
| `warn` | A weakness or risky configuration was observed. |
| `fail` | A clear exposure matching the check was observed. |
| `confirmed` | A controlled validation produced direct evidence for the finding. |
| `unknown` | The check could not complete, usually because the target was unreachable or returned an unexpected response. |

Each result also includes a severity, a short summary, the observed evidence, a recommendation and the duration of the check. The report preserves the evidence that supported the status.

Authentication gates, WAF challenges, rate-limit responses and gateway errors are treated as inconclusive. Content checks are skipped in those cases instead of being reported as missing protections or exposures.

## Profiles

Profiles group checks by assessment goal:

| Profile | Focus |
| --- | --- |
| `full` | All available modules. |
| `free` | Headers and cookies only; one limited scan per 24 hours. |
| `web` | Web policy: headers, cookies, CORS, methods, disclosure and listing. |
| `infrastructure` | Transport, methods, disclosure and sensitive-file exposure. |
| `php` | PHP runtime and PHP2Shell exposure. |

You can also select individual modules through the API.

## Confidence and caveats

A remote assessment sees only what the target exposes to an unauthenticated request. It cannot prove the absence of a vulnerability, inspect server internals or understand application-specific authorization rules. Version correlation identifies a potentially affected runtime; it does not by itself prove exploitability.

The report records these caveats next to the result instead of hiding them. A `pass` result means the checked condition was not observed at the time of the assessment. It is not a guarantee.

## Deterministic orchestration

The report includes a deterministic plan that groups next actions by priority, lists coverage gaps and records an evidence manifest. The plan is generated from the observed results. No generative model invents findings or changes a status.

## Re-assessment

Run the same profile after remediation and compare the new evidence with the original report. Keep the original report for the audit trail, and treat changes in the target or its dependencies as reasons to re-assess.
