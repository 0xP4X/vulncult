---
description: Regulator Autopilot - what the directive requires, what VulnCult proves, what is overdue
argument-hint: [all]
---

Use the VulnCult MCP tools to report regulatory coverage for the user's organization.

Call `compliance_status` (pass `only_needing_action=false` if the argument is `all`).

Summarize: framework and version, tier, how many sections VulnCult evidences and how many are current, due soon, overdue or without a scan. List overdue and no-scan sections first with their next due dates, then register sections still to record.

Be exact about the boundary: VulnCult tests from the internet only. Sections marked partial still need the institution's own work (shown as "not covered"), and a penetration test is never fully automated. If there is no programme yet, point the user to Account > Compliance in the web app.
