---
description: Portfolio view - every assessed site with its grade, trend and what to fix first
argument-hint: [optional host]
---

Use the VulnCult MCP tools to show the security status of the user's sites.

If a host was given (`$ARGUMENTS`), call `target_history` for it. Otherwise call `security_status`.

Present a compact table: site, grade (A best, F worst), score, trend versus the previous scan, last scan date. A null grade means the scan could not see enough of the target (firewall challenge, redirect, access control); say so plainly and never treat it as a pass.

Then pick the weakest graded site, call `get_scan` for its latest run, and list its top three fixes with why each matters. Offer to compare its last two scans with `compare_scans`.

Do not invent findings. Do not request raw evidence.
