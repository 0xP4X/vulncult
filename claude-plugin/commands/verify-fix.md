---
description: Compare two VulnCult runs and verify whether remediation worked
argument-hint: <base-run-id> <current-run-id>
---

Use the VulnCult MCP tools to verify a remediation change.

Arguments: `$ARGUMENTS`

Parse the base run ID and current run ID. If either is missing, ask for both. Then call `compare_scans` with the current run first and the base run second.

Report:

- whether risk improved, regressed or stayed the same;
- resolved checks and the evidence digests;
- new or regressed checks, ordered by severity;
- persisted checks and severity changes;
- removed checks or verification gaps, and why they are not proof of a fix;
- the next verification step.

Do not describe a missing check as resolved. Do not claim the target is secure from a single comparison. Do not request raw evidence.
