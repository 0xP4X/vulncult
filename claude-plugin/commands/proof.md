---
description: Get tamper-evident, signed proof of an assessment and optionally share it
argument-hint: <run-id> [share]
---

Use the VulnCult MCP tools to produce proof of an assessment.

Arguments: `$ARGUMENTS`. If no run ID was given, call `list_scans` and ask which report to prove.

1. Call `get_proof` for the run. Report the site, ledger entry number, recording time and each local verification check (canonical body, fingerprint, published key, Ed25519 signature).
2. Explain in one sentence what the proof shows: VulnCult signed this result at that time and it has not been altered since. It does not prove the site is secure today.
3. Only if the user asked to share (the word "share" in the arguments, or they confirm when you ask), call `share_proof` and give them the public verify link. The public page shows the host, timing and the signed result summary, never raw evidence.

If a user pastes a receipt, call `verify_receipt` with it instead.
