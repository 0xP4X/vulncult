---
description: Triage saved VulnCult reports and identify the next review actions
argument-hint: [optional run-id]
---

Use the VulnCult MCP tools to triage saved reports.

If a run ID was provided (`$ARGUMENTS`), read it. Otherwise call `list_scans` and show the most recent reports with target, date, profile, risk and finding count, then ask which report to review.

For the selected report:

1. Call `get_assessment_brief`.
2. Explain the highest-priority items and their recorded status.
3. Call out coverage gaps, skipped checks and limitations.
4. Propose a remediation order and the exact checks to re-run.

Do not invent findings or CVEs. Do not request raw evidence. Treat the report as sensitive operational data.
