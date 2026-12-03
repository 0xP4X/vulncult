---
description: Regulator Autopilot - what your organization's compliance framework requires, what VulnCult proves, what is overdue
argument-hint: [all]
---

Use the VulnCult MCP tools to report compliance coverage for the user's organization.

Call `compliance_status` (pass `only_needing_action=false` if the argument is `all`).

Summarize: framework and version, tier, how many requirements VulnCult evidences and how many are current, due soon, overdue or without a scan. List overdue and no-scan requirements first with their next due dates, then register requirements still to record.

Be exact about the boundary: VulnCult tests from the internet only. Requirements marked partial still need the organization's own work (shown as "not covered"), and a penetration test is never fully automated. If the tool returns not found, tell the user that compliance frameworks are not available in VulnCult yet.
