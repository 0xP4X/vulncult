# Regulator Autopilot — design

Date: 2026-12-03. Status: draft for approval.
Research basis: vault dossier "What problems should VulnCult solve 2026-12" (Bank of Ghana CISD 2026, CBN 2024, CSA licensing FAQ).

## Intent and why

Regulated financial institutions in Ghana (and later Nigeria) must now run security tests on fixed, tier-based schedules, fix what they find within timelines their committee approves, assess their suppliers, test their AI systems, and report the whole programme to their board every quarter. Today that is spreadsheets, consultants and scrambling before an examination.

Regulator Autopilot turns that obligation into a product: VulnCult knows the institution's tier, runs and schedules what it can test, ties every result to the directive paragraph it satisfies, tracks fixes against approved deadlines, keeps a light register for everything it cannot test, drafts the quarterly board report, and produces an evidence pack an examiner can verify independently through the [Security ledger](../../../scanner/ledger.py).

Why it is worth subscribing to: the obligation is legal, recurring (monthly to annual) and examined. Global scanners do not map to CISD paragraphs or prove evidence integrity; GRC tools do not run the tests. The owner chose approach C (below) and delegated remaining product decisions; every such decision here is marked **(call)**.

## Who it serves

- **Primary user:** the institution's CISO or risk manager (the directive allows Tier 2–5 to assign CISO duties to a risk manager or outsource them).
- **Secondary:** the security committee and board (read the quarterly report), Bank of Ghana examiners (verify the pack), and VulnCult staff or a licensed partner firm delivering it as a managed service.
- Institutions covered by CISD 2026: banks, ARB Apex, DEMIs, payment providers, microfinance, leasing, community banks, digital credit providers, virtual-asset providers, forex bureaus (tiers 1–5, Annexure A).

## Goals

1. An institution picks its regulator, tier and institution type; VulnCult generates its obligation calendar (what is due when).
2. Every VulnCult assessment result is mapped, deterministically and visibly, to the directive paragraphs it gives evidence for, with honest coverage (full, partial, none).
3. Paragraphs VulnCult cannot test have a light register: status, owner, evidence files, last review, committee approval.
4. Remediation deadlines per severity, set and approved by the institution, drive due dates on findings; closure requires a re-test that passes (verified closure) or a recorded risk acceptance.
5. A quarterly board report, drafted by AI from computed facts, edited and approved by a person, exported as PDF.
6. An examiner pack for a period: coverage matrix, test history, remediation log, risk acceptances, board reports, all fingerprinted and recorded in the ledger, verifiable from a link.

## Non-goals

- Internal or authenticated scanning, SAST, SIEM/SOC monitoring, red teams, drills, HR, physical security. These appear in the register only, never as automated.
- Submitting anything to the Bank of Ghana on the institution's behalf.
- A general-purpose GRC product (custom frameworks, policy authoring, audit workflows) in v1.
- Nigeria's CBN framework in v1 beyond the catalogue structure (see phasing).

## Anti-goals (would be a failure even if it works)

- **Overstated coverage.** Claiming a paragraph is satisfied when VulnCult only covers the external part. Every mapping states its coverage level and what is still needed.
- **AI deciding compliance.** AI may draft text and suggest mappings; it never sets a paragraph's status, closes a finding or approves anything.
- **Unverifiable numbers.** Any figure in a board report or pack that cannot be traced to a stored record.
- **Silent data egress.** Institution data sent to an AI provider without the institution opting in.

## Constraints

- **Licensing:** paid VAPT in Ghana is a licensed service (Act 1038 s.49; claim is provisional, confirm with counsel). Selling Autopilot to Ghanaian institutions requires VulnCult (or its delivery partner) to hold a CSA licence. The product stores and prints the provider's licence number on packs **(call)**. Obtaining the licence is a business task, outside this build.
- **Directive text is the source of truth.** Paragraph numbers and wording come from CISD 2026 (March 2026). Annexure H (testing frequency table) did not extract as text; its figures must be transcribed manually from the PDF before the calendar ships. Body text already gives: scans monthly (T1–2) to semi-annual (T4–5) (§116); patch/config validation monthly (T1–2), quarterly (T3), semi-annual (T4–5) (§118); app/API testing at least quarterly for T1–2, re-test after significant change (§119); pentest bi-annual (T1–2), annual (T3), annual external-only (T4–5) (§120).
- **No fixed remediation days in the directive.** Timelines are set by the CISO and approved by the committee (§20, §21, §116.3). The product must not invent defaults as regulatory fact.
- **Existing platform:** Django 5.2 + Postgres, React SPA, organizations with roles (owner, admin, member, viewer), `ScanSchedule`, `FindingException`, compliance mapper (`scanner/compliance.py`), posture model, ledger, PDF renderer. Build on these.
- **No file storage or AI provider exists yet.** Both are new infrastructure (see "Left to the builder").

## Approaches considered

| | Approach | Trade-off |
|---|---|---|
| A | Testing duties only | Small and honest, but the CISO still needs a second tool; board report covers a fraction of the programme. |
| B | Whole directive as a full compliance product | Very sticky; effectively a GRC build, months of work, competes with GRC vendors on their ground. |
| **C** | **Automate what VulnCult tests; light register for the rest** | **Chosen by the owner.** Board report and pack cover the full programme without building full GRC. |

Build approach **(call):** inside the existing Django app and SPA, with the directive catalogue as versioned, code-seeded data (like `scanner/compliance.py`), so adding CBN later is data plus a few rules, not new code. A separate service or a configurable framework builder was rejected as more work with no user-visible gain in v1.

## Design

### 1. Regulatory catalogue (versioned data)

A catalogue file per framework, e.g. `bog-cisd-2026`, version-pinned. Each requirement:

- `ref` (e.g. `116`, `119.2`), title, short paraphrase (not the full legal text), part.
- `kind`: `testing` | `programme` (governance, HR, physical, etc.).
- `coverage` by VulnCult: `automated` (VulnCult evidence fully satisfies), `partial` (VulnCult covers the external part; the rest needs register evidence), `none`.
- `frequency` per tier (1–5) where the directive sets one; `null` otherwise.
- `check_map`: which VulnCult check ids/modules give evidence, and what they cannot cover (text shown to the user).
- `proportionality`: per-tier notes from Annexure A (e.g. "may apply for exemption").

Granularity **(call):** testing sections at sub-paragraph level (§116–128); all other sections at section level (~120 register rows). Enough for an examiner, small enough to maintain.

Initial coverage judgements **(call; to be reviewed against the PDF):**
- §116 vulnerability assessment — partial (external assets only).
- §119 web/API testing — partial (external, unauthenticated DAST only; no SAST).
- §120 penetration testing — partial for Tier 1–3; for Tier 4–5 "annual external-only" — partial at most, since VulnCult runs automated assessments, not a manual pentest **(call: never mark a pentest requirement as fully automated)**.
- §122 AI/ML testing — partial once the chatbot-testing module exists; none until then.
- §128 third-party assessment — partial (outside-in assessment of a supplier's internet-facing assets).
- §35 websites and web applications protection — partial.
- Everything else — none (register only).

### 2. Programme (per organization)

New per-organization record: regulator framework + version, tier (1–5), institution type, reporting quarter start, licensed provider details, AI opt-in flag, remediation policy. One programme per organization in v1 **(call)**.

### 3. Assets in scope

The programme lists the institution's internet-facing assets (reuse `Asset`). Each asset must pass **domain ownership verification** (DNS TXT record or a file at a well-known path) before scheduled testing for the programme runs **(call)**. Assets given as IP addresses verify by the file method only **(call)**. Verification is re-checked before each scheduled run; a failed re-check pauses that asset's schedule and shows on the matrix. This is the prerequisite already identified on the roadmap and is required for an examiner to trust that tests ran against the institution's own systems.

### 4. Obligation calendar

Generated from tier + catalogue frequencies: each testing obligation becomes recurring due items ("§116 external vulnerability scan, monthly, next due 31 Jan"). VulnCult-automatable items create or update `ScanSchedule` entries for verified assets; non-automatable items (internal scans, red team, drills) appear as register due dates. States: upcoming, due, done (with evidence link), overdue. Overdue items notify the org's owners/admins (email + in-app) **(call)**.

### 5. Coverage matrix

The central screen: every requirement as a row with status, coverage level, latest evidence, next due date and owner. Automated rows derive status from evidence recency against the required frequency (e.g. §116 is "current" if a verified-asset scan ran within the tier's interval). Register rows show the human-set status.

```
§     Requirement                      Coverage   Status        Evidence                Next due
116   Vulnerability assessment         Partial    Current       Scan 2 Jan · 4 assets   31 Jan
      ↳ Still needed: internal network scans (upload evidence)
119   Web application & API testing    Partial    Overdue 3d    Last: 28 Sep            30 Dec
120   Penetration testing              Partial    In progress   Vendor report pending   30 Jun
47    SIEM                             Register   Implemented   SIEM-policy.pdf (Oct)   Review Apr
```

### 6. Register (light)

For each requirement (and for the uncovered part of partial ones): status (`not started`, `in progress`, `implemented`, `not applicable`, `exempt — proportionality`), owner (org member), evidence files with descriptions, last reviewed date, and committee approval (approver name, date, minute reference). Every status change is audited. Evidence files are fingerprinted (SHA-256) when uploaded; the fingerprint goes into the pack.

### 7. Remediation policy and verified closure

- The institution sets deadlines per severity (critical/high/medium/low) and records the committee approval (date, reference). Until set, the product shows "No approved remediation policy" as a gap, rather than a default **(call)**. A suggested starting point (e.g. 7/30/90/180 days) may be offered, clearly labelled as a suggestion, not a requirement.
- Each open exposure or hardening finding on an in-scope asset gets a due date.
- Closure is **verified** only when a later scan of the same asset shows the check passing; the closure event is recorded in the ledger. Manual closure is allowed only as a **risk acceptance**: reuse `FindingException`, extended with committee approval fields (approver, date, reference, review date).
- Grading uses the posture model unchanged; the matrix reports remediation performance (on-time %, overdue count) separately.

### 8. AI: where and how

Model provider **(call):** Anthropic Claude via the API (latest Sonnet-class model for drafting), behind one service module, so it can be swapped. Default **off** per organization; the CISO opts in, with a plain statement of what is sent.

- **Board report drafting.** The report's numbers, tables and lists are computed deterministically. AI receives only those structured facts (no raw evidence, no files) and drafts the narrative: summary, notable changes, risks needing committee decisions. Every sentence that states a figure must reference a computed fact id; the renderer rejects a draft whose figures don't match the facts. A person edits and approves; only the approved version is signed. Without opt-in, a template narrative is generated instead.
- **Evidence classification.** When a file is uploaded to the register, AI may suggest which requirement(s) it supports and summarise it. Suggestions require a person to confirm. Sending file contents requires the opt-in plus a per-upload confirmation **(call)**.
- **Gap assistant.** On request, AI lists what is still missing for the next examination, from the coverage matrix only.
- Never: AI setting statuses, closing findings, approving reports, or mapping checks to paragraphs (that mapping is the deterministic catalogue).

### 9. Quarterly board report

Sections: programme summary (tier, coverage %, posture grade trend), testing performed vs required this quarter, open exposures by severity with remediation performance, overdue obligations, risk acceptances awaiting or granted, third-party assessments, incidents (manual entry, reporting to BoG is the institution's duty), decisions requested from the committee. Lifecycle: draft → in review → approved (records approver) → signed into the ledger → PDF via the existing renderer styling.

### 10. Examiner pack

For a chosen period: coverage matrix snapshot, test history with ledger receipts, remediation log, risk acceptances with approvals, register evidence index (file names, fingerprints, dates; files themselves included only on request), approved board reports, programme settings and provider licence details. Output: PDF summary plus a JSON manifest; the manifest's fingerprint is recorded in the ledger, and a share link lets an examiner verify integrity with the existing `/verify` flow. Shared packs are read-only and withdrawable, like proof links.

### 11. Roles

Owner/admin: programme settings, remediation policy, approvals, sharing packs. Member: register updates and evidence uploads. Viewer (e.g. board member): read-only matrix and approved reports. Approvals record the approving person; the same person may not both draft and approve a board report **(call)**.

### 12. Packaging

Sold as a plan add-on or a "Regulated" plan tier priced by institution tier **(call; pricing set by the owner later)**. It includes every Business entitlement (full reports, exports, API). Free/Business plans see a read-only preview of the matrix for their tier. Overdue and approval notifications use the existing email sender **(call)**.

## Phasing (call)

1. **Foundation:** catalogue for CISD 2026 (testing sections at sub-paragraph level, others at section level, Annexure H transcribed), programme settings, domain verification, coverage matrix with automated status, register without file uploads.
2. **Remediation:** policy with approval, due dates, verified closure, risk-acceptance approvals, overdue notifications.
3. **Evidence and reporting:** file storage, evidence uploads with fingerprints, board report (template first, then AI drafting with opt-in), examiner pack with ledger signing.
4. **AI assists and Nigeria:** evidence classification, gap assistant; CBN 2024 catalogue.

Each phase ships independently and is useful on its own.

## Left to the builder

- File storage backend for evidence (private object storage or a Fly volume; encrypted at rest, per-org isolation, size limit around 25 MB per file, allowed types PDF/images/office documents).
- Data model shapes and migrations, API endpoints, SPA screens (follow existing account-area patterns).
- Notification mechanism details.
- Annexure H transcription and the final coverage judgement per paragraph (must be reviewed against the PDF; flag any doubt as `partial`).
- AI prompt design, fact-id referencing format, draft validation, cost controls.
- Tests: catalogue integrity, calendar generation per tier, coverage status derivation, verified closure, approval separation, pack fingerprint verification, AI-off paths.

## Open risks

- Licence status: selling before VulnCult or its partner holds a CSA licence would expose customers and VulnCult.
- Directive wording changes: catalogue is versioned; packs record the catalogue version used.
- Examiner acceptance of ledger-signed evidence is untested; the pack must stand on its own as a readable document even if the examiner ignores the signatures.
