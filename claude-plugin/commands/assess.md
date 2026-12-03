---
description: Run an authorized VulnCult assessment and summarize the evidence
argument-hint: <url> [profile] [authorization-reference]
---

Use the VulnCult MCP tools to assess a target.

Arguments: `$ARGUMENTS`

Before calling `scan_target`:

1. Confirm the user owns the target or has written permission to assess it.
2. Ask for a short authorization reference if one was not provided. Do not invent one.
3. Use a profile from `list_modules` (default `full`).

Call `scan_target` with `authorized=true` and the authorization reference. Then call `get_assessment_brief` for the new run. Summarize:

- the grade and score (a null grade means the scan could not see enough, which is not a pass) and check counts;
- the top three review items and why they were recorded;
- module coverage and any skipped checks;
- the verification steps for remediation;
- that the run is signed into the ledger, and that `get_proof` gives tamper-evident proof of it.

Do not request or repeat raw response bodies, cookies, credentials or full headers. Do not claim a clean report proves the target is secure. Do not suggest exploitation. Human review is required before production changes or disclosure.
