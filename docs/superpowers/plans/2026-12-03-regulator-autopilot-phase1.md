# Regulator Autopilot — Phase 1 (Foundation) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** An organization regulated by the Bank of Ghana sets its CISD 2026 tier, verifies its internet-facing domains, and sees a coverage matrix of every directive section with honest automated status plus a light register for the rest.

**Architecture:** A versioned, code-seeded CISD catalogue (like `scanner/compliance.py`) feeds a pure coverage engine that derives status from stored `Run` reports of verified programme assets and from register entries. New models hang off `Organization`; domain verification is added to `Asset`. JSON endpoints under `/api/compliance/...` feed a new account page `/account/compliance`.

**Tech Stack:** Django 5.2, Postgres (SQLite in tests), dnspython, existing `verifier` request helpers; React 19 + TanStack Query + Tailwind v4 SPA.

**Spec:** `docs/superpowers/specs/2026-12-03-regulator-autopilot-design.md` (phase 1 = sections 1–6 and 11 of the design, minus file uploads).

## Global Constraints

- Framework id `bog-cisd-2026`, catalogue version `2026.03` (directive dated March 2026).
- Tiers are integers 1–5. Coverage values: `automated`, `partial`, `none`. Register statuses: `not_started`, `in_progress`, `implemented`, `not_applicable`, `exempt_proportionality`.
- Frequencies that only Annexure H defines are stored as `None` with `pending_annexure_h=True`, never guessed. Known body-text frequencies (days): §116 T1–2 30, T4–5 182; §117 all tiers 90; §118 T1–2 30, T3 90, T4–5 182; §119 T1–2 90; §120 T1–2 182 ("bi-annually" = twice a year, per context), T3 365, T4–5 365 (external only); §121 T1–2 365, T3 730, T4–5 1095.
- No requirement may ever be `automated` if it is a penetration test (§120): `partial` at most.
- §128 third-party assessment is register-only (`none`) in phase 1 (deviation from the design noted: suppliers' domains cannot be verified by the institution; automated later with vendor evidence exchange).
- Programme testing runs only on assets with `verified_at` set; Autopilot schedules them monthly regardless of tier (meets or exceeds every tier's §116 frequency).
- Only org `owner`/`admin` may change programme settings, assets or verification; `member` may edit register entries; `viewer` read-only.
- Paraphrase directive sections; do not copy long passages of the directive text.
- Tests run serially: `unset VV_ANALYTICS_ENABLED VV_VERIFY_SCOPE; python3 manage.py test <label> --parallel 1`.
- Commit after every task (owner's standing rule). Do not push or deploy.

## Review Focus

1. A programme asset whose verification later fails (TXT removed): its schedule must pause and the matrix must stop counting its runs as evidence — test in Task 6 (`test_reverify_failure_pauses_schedule`) and Task 4 (`test_unverified_asset_runs_are_ignored`).
2. Verification fetch must not become an SSRF tool: a hostname resolving to a private address under public scope must fail closed — test in Task 3 (`test_file_check_refuses_private_address`).
3. Runs whose report hit a WAF challenge or redirect (no grade, `posture.complete == False`) must not count as evidence for §116/§119 — test in Task 4 (`test_incomplete_runs_do_not_count`).
4. Changing tier must immediately change due dates and statuses, with no stale cached state — test in Task 4 (`test_tier_change_changes_due_dates`).
5. A user in two organizations must only see and edit the programme of the organization they are viewing (existing session switch) — test in Task 5 (`test_programme_scoped_to_current_org`).

---

### Task 1: CISD 2026 catalogue

**Files:**
- Create: `scanner/regulatory/__init__.py`, `scanner/regulatory/catalogue.py`, `scanner/regulatory/bog_cisd_2026.py`
- Test: `scanner/test_regulatory_catalogue.py`

**Interfaces:**
- Produces:
  - `Requirement` (frozen dataclass): `ref: str`, `title: str`, `summary: str`, `part: str`, `kind: Literal["testing","programme"]`, `coverage: Literal["automated","partial","none"]`, `frequency_days: dict[int, int | None]` (keys 1–5), `pending_annexure_h: bool`, `check_ids: tuple[str, ...]`, `modules: tuple[str, ...]`, `not_covered: str`, `proportionality: dict[int, str]`.
  - `get_framework(framework_id: str) -> Framework` where `Framework` has `id`, `name`, `version`, `source_url`, `requirements: tuple[Requirement, ...]`, `by_ref(ref) -> Requirement`.
  - `FRAMEWORKS: dict[str, Framework]` with key `"bog-cisd-2026"`.

- [ ] **Step 1: Write the failing tests**

```python
class CatalogueTests(SimpleTestCase):
    def test_framework_metadata(self):
        fw = get_framework("bog-cisd-2026")
        self.assertEqual(fw.version, "2026.03")
        self.assertTrue(fw.source_url.startswith("https://www.bog.gov.gh/"))

    def test_every_section_1_to_129_present_once(self):
        fw = get_framework("bog-cisd-2026")
        sections = {r.ref.split(".")[0] for r in fw.requirements}
        self.assertEqual(sections, {str(n) for n in range(1, 130)})
        self.assertEqual(len({r.ref for r in fw.requirements}), len(fw.requirements))

    def test_known_frequencies(self):
        fw = get_framework("bog-cisd-2026")
        self.assertEqual(fw.by_ref("116").frequency_days[1], 30)
        self.assertEqual(fw.by_ref("116").frequency_days[5], 182)
        self.assertIsNone(fw.by_ref("116").frequency_days[3])
        self.assertTrue(fw.by_ref("116").pending_annexure_h)
        self.assertEqual(fw.by_ref("120").frequency_days[2], 182)
        self.assertEqual(fw.by_ref("118").frequency_days[3], 90)

    def test_pentest_never_automated_and_128_register_only(self):
        fw = get_framework("bog-cisd-2026")
        self.assertNotEqual(fw.by_ref("120").coverage, "automated")
        self.assertEqual(fw.by_ref("128").coverage, "none")

    def test_partial_rows_explain_what_is_missing(self):
        for r in get_framework("bog-cisd-2026").requirements:
            if r.coverage == "partial":
                self.assertTrue(r.not_covered.strip(), r.ref)
                self.assertTrue(r.check_ids or r.modules, r.ref)

    def test_mapped_checks_exist_in_engine(self):
        import verifier
        modules = {m["id"] for m in verifier.MODULE_CATALOG}
        for r in get_framework("bog-cisd-2026").requirements:
            self.assertTrue(set(r.modules) <= modules, r.ref)
```

- [ ] **Step 2: Run** `python3 manage.py test scanner.test_regulatory_catalogue --parallel 1` — expect ImportError.

- [ ] **Step 3: Implement.** `catalogue.py` holds the dataclasses, `get_framework` (raises `KeyError` for unknown ids) and validation run at import (unique refs, tiers 1–5 present). `bog_cisd_2026.py` holds the data:
  - Section numbers and titles 1–129: transcribe from the directive's table of contents (download `https://www.bog.gov.gh/wp-content/uploads/2020/06/Cyber-Information-Security-Directive-2026.pdf`, read pages i–xii). Programme sections are one row each, `kind="programme"`, `coverage="none"`.
  - Testing rows at sub-paragraph level for §116–§128 where the directive numbers them (e.g. `116`, `116.2`, `116.3`).
  - Coverage and mapping (judgement, keep wording in `not_covered`):
    - `35` partial — modules `headers`, `tls`, `csp_deep`, `clickjacking`, `cdn_waf`; not covered: "WAF configuration and server-side controls".
    - `116` partial — any full-profile assessment of verified assets; not covered: "internal network devices, servers and workstations".
    - `117` partial — modules `tls`, `headers`; not covered: "CIS/NIST baseline checks on internal systems".
    - `119` partial — modules `web_vulns`, `headers`, `cors`, `cookies`, `api_discovery`; not covered: "authenticated testing, mobile apps, SAST".
    - `120` partial — modules `web_vulns`, `active_exploits`; not covered: "manual penetration testing by a qualified tester and internal perimeter".
    - Everything else `none`.
  - Proportionality notes from Annexure A where it names an exemption or outsourcing option (e.g. §10–12 CISO outsourcing for Tier 2–5).

- [ ] **Step 4: Run tests** — expect PASS.
- [ ] **Step 5: Commit** `feat(regulatory): Bank of Ghana CISD 2026 catalogue`.

---

### Task 2: Models and migration

**Files:**
- Modify: `scanner/models.py` (add to `Asset`; add three models at end)
- Create: migration `scanner/migrations/0040_regulator_autopilot.py` (via makemigrations)
- Modify: `scanner/admin.py` (register the three models read-mostly)
- Test: `scanner/test_regulatory_models.py`

**Interfaces:**
- Produces:
  - `Asset` new fields: `verification_token: CharField(64, blank)`, `verification_method: CharField(8, blank, choices dns|file)`, `verified_at: DateTimeField(null)`, `verification_checked_at: DateTimeField(null)`, `verification_error: CharField(255, blank)`. Property `is_verified -> bool`.
  - `ComplianceProgramme`: `organization: OneToOne(Organization, CASCADE, related_name="compliance_programme")`, `framework: CharField(32, default "bog-cisd-2026")`, `catalogue_version: CharField(16)`, `tier: PositiveSmallInteger(1–5, validators)`, `institution_type: CharField(64)`, `quarter_start_month: PositiveSmallInteger(default 1)`, `provider_name: CharField(200, blank)`, `provider_licence_no: CharField(64, blank)`, `ai_opt_in: Boolean(default False)`, `created_at`, `updated_at`.
  - `ProgrammeAsset`: `programme: FK(ComplianceProgramme, CASCADE, related_name="assets")`, `asset: FK(Asset, CASCADE)`, `schedule: FK(ScanSchedule, SET_NULL, null)`, `added_by: FK(user, SET_NULL, null)`, `added_at`; unique `(programme, asset)`.
  - `RegisterEntry`: `programme: FK(..., related_name="register")`, `ref: CharField(16)`, `status: CharField(24, choices per Global Constraints, default not_started)`, `owner: FK(user, SET_NULL, null)`, `notes: TextField(blank)`, `last_reviewed_on: DateField(null)`, `approved_by: CharField(150, blank)`, `approved_on: DateField(null)`, `approval_ref: CharField(120, blank)`, `updated_by: FK(user, SET_NULL, null)`, `updated_at`; unique `(programme, ref)`.

- [ ] **Step 1: Failing tests**

```python
class RegulatoryModelTests(TestCase):
    def test_one_programme_per_org_and_tier_bounds(self):
        org = make_org()
        ComplianceProgramme.objects.create(organization=org, catalogue_version="2026.03", tier=2, institution_type="bank")
        with self.assertRaises(IntegrityError):
            ComplianceProgramme.objects.create(organization=org, catalogue_version="2026.03", tier=3, institution_type="bank")

    def test_invalid_tier_rejected_by_full_clean(self):
        p = ComplianceProgramme(organization=make_org(), catalogue_version="2026.03", tier=6, institution_type="bank")
        with self.assertRaises(ValidationError):
            p.full_clean()

    def test_register_ref_unique_per_programme(self): ...  # second entry with same ref raises IntegrityError

    def test_asset_is_verified_property(self):
        a = make_asset(); self.assertFalse(a.is_verified)
        a.verified_at = timezone.now(); self.assertTrue(a.is_verified)
```

- [ ] **Step 2: Run** — expect failures.
- [ ] **Step 3: Add fields/models, run `python3 manage.py makemigrations scanner -n regulator_autopilot`, register admin classes (list display: organization, tier, framework; programme assets; register entries with status filter).**
- [ ] **Step 4: Run tests + `scanner.test_admin_actions`** (admin smoke test renders every registered model) — expect PASS.
- [ ] **Step 5: Commit** `feat(regulatory): programme, register and asset verification models`.

---

### Task 3: Domain ownership verification

**Files:**
- Create: `scanner/domain_verification.py`
- Test: `scanner/test_domain_verification.py`

**Interfaces:**
- Consumes: `Asset` fields from Task 2; `verifier.parse_target`, `verifier.pinned_dns`, `verifier.request_once`; `settings.VERIFIER_SCOPE`.
- Produces:
  - `issue_token(asset: Asset) -> str` — sets `verification_token` to `secrets.token_urlsafe(24)` if empty; returns it.
  - `instructions(asset: Asset) -> dict` — `{"dns": {"name": "_vulncult-challenge.<host>", "type": "TXT", "value": "vulncult-verify=<token>"}, "file": {"url": "https://<host>/.well-known/vulncult-verification.txt", "content": "<token>"}, "dns_allowed": bool}`; `dns_allowed` is False for IP-address assets.
  - `verify(asset: Asset) -> VerificationResult` (dataclass `ok: bool`, `method: str`, `detail: str`) — tries DNS (skipped for IPs) then file; on success sets `verified_at` (first time), `verification_method`, `verification_checked_at`, clears error; on failure sets `verification_checked_at`, `verification_error`, and clears `verified_at`.

- [ ] **Step 1: Failing tests** (mock `dns.resolver.resolve` and `verifier.request_once`)

```python
def test_dns_txt_verifies(self): ...  # resolver returns 'vulncult-verify=<token>' -> ok, method "dns", verified_at set
def test_file_verifies_when_dns_missing(self): ...  # NXDOMAIN, file body == token -> ok, method "file"
def test_ip_asset_uses_file_only(self): ...  # resolver never called; instructions()["dns_allowed"] is False
def test_wrong_token_fails_and_clears_previous_verification(self): ...  # previously verified -> verified_at None, error text set
def test_file_check_refuses_private_address(self): ...  # @override_settings(VERIFIER_SCOPE="public"); host resolves to 10.0.0.5 -> ok False, request_once never called
def test_file_check_ignores_html_catch_all(self): ...  # 200 text/html page containing token inside markup -> ok False (body.strip() must equal token exactly)
```

- [ ] **Step 2: Run** — expect failures.
- [ ] **Step 3: Implement.** File check: `parse_target(f"https://{host}", scope=settings.VERIFIER_SCOPE)` then inside `with pinned_dns(target):` call `request_once("GET", url, timeout=8.0, verify_tls=True)`; compare `body.strip() == token`. DNS: `dns.resolver.resolve(name, "TXT", lifetime=5.0)`, join strings per record.
- [ ] **Step 4: Run** — expect PASS.
- [ ] **Step 5: Commit** `feat(regulatory): domain ownership verification (DNS TXT or well-known file)`.

---

### Task 4: Coverage engine and obligation calendar

**Files:**
- Create: `scanner/regulatory/coverage.py`
- Test: `scanner/test_regulatory_coverage.py`

**Interfaces:**
- Consumes: `get_framework`, `Requirement` (Task 1); models (Task 2); `scanner.posture.assess`.
- Produces:
  - `evidence_runs(programme: ComplianceProgramme) -> list[Run]` — runs of **verified** programme assets (match `Run.target` hostname to `Asset.hostname`), newest first, excluding runs whose `assess(report["checks"])["complete"]` is False.
  - `requirement_row(programme, req: Requirement, *, as_of: date, runs: list[Run], entry: RegisterEntry | None) -> dict` with keys `ref, title, summary, kind, coverage, not_covered, frequency_days, pending_annexure_h, automated_status, last_evidence_at, last_evidence_run_id, next_due, register_status, owner, approved_on, proportionality`.
    - `automated_status` (only for `automated`/`partial`): `"no_evidence"` if no qualifying run (a run qualifies when its `modules` intersect `req.modules`, or for §116 when profile is `full`); `"not_scheduled"` if frequency for tier is None; else `"current"` (age ≤ interval − 7 days), `"due_soon"` (within the last 7 days of the interval), `"overdue"` (age > interval). `next_due = last_evidence_at + interval`.
  - `coverage_matrix(programme, *, as_of: date | None = None) -> dict` — `{"framework": {...}, "tier": int, "rows": [...], "summary": {"total": n, "automated_or_partial": n, "current": n, "overdue": n, "register": {status: count}}}`. Rows ordered by numeric ref.

- [ ] **Step 1: Failing tests** (create runs with `created_at` set and reports carrying `modules`/`checks`)

```python
def test_current_due_soon_overdue(self): ...      # tier 1, §116 interval 30: runs aged 5d -> current, 25d -> due_soon, 40d -> overdue
def test_no_evidence_when_no_runs(self): ...
def test_not_scheduled_when_frequency_pending(self): ...  # tier 3 §116 -> "not_scheduled"
def test_unverified_asset_runs_are_ignored(self): ...
def test_incomplete_runs_do_not_count(self): ...   # report with an access_control check -> ignored
def test_register_status_shown_for_programme_rows(self): ...  # RegisterEntry(ref="47", status="implemented")
def test_tier_change_changes_due_dates(self): ...  # same run, tier 1 vs tier 4 -> next_due differs (30 vs 182 days)
def test_summary_counts(self): ...
```

- [ ] **Step 2: Run** — expect failures.
- [ ] **Step 3: Implement** the three functions; no caching.
- [ ] **Step 4: Run** — expect PASS.
- [ ] **Step 5: Commit** `feat(regulatory): coverage matrix and obligation status`.

---

### Task 5: API

**Files:**
- Create: `scanner/regulatory/views.py`
- Modify: `scanner/urls.py` (add routes)
- Test: `scanner/test_regulatory_api.py`

**Interfaces:**
- Consumes: Tasks 1–4; `scanner.organizations.current_membership(user, request)`; `scanner.views._payload, error, require_same_origin`; `scanner.audit.log_audit`.
- Produces routes (all require sign-in and an active org membership; JSON):
  - `GET /api/compliance/frameworks` — list of frameworks with tiers and institution types.
  - `GET|POST|PATCH /api/compliance/programme` — GET returns `{"programme": {...} | null, "role": ...}`; POST creates (owner/admin; body `framework, tier, institution_type`); PATCH updates `tier, institution_type, quarter_start_month, provider_name, provider_licence_no` (owner/admin).
  - `GET /api/compliance/matrix` — `coverage_matrix(...)`.
  - `GET|POST /api/compliance/assets` — list programme assets with verification state and `instructions()`; POST `{asset_id}` or `{target}` adds (creates `Asset` owned by the requester when given a target) (owner/admin).
  - `POST /api/compliance/assets/<id>/verify` — runs `verify()`; on success creates the monthly `ScanSchedule` (Task 6) (owner/admin).
  - `DELETE /api/compliance/assets/<id>` — removes from programme and deletes its schedule (owner/admin).
  - `PATCH /api/compliance/register/<ref>` — upsert `status, owner_id, notes, last_reviewed_on, approved_by, approved_on, approval_ref` (owner/admin/member; 400 for unknown ref or status).
  - Every mutation writes an audit entry (`AuditLog.Action.SETTING_CHANGED`, resource `SETTING`, metadata with programme id and change).

- [ ] **Step 1: Failing tests**

```python
def test_owner_creates_programme_and_reads_matrix(self): ...   # POST tier 2 -> 201; GET matrix -> rows length == len(framework.requirements)
def test_member_cannot_change_tier_but_can_edit_register(self): ...  # PATCH programme 403; PATCH register/47 200
def test_viewer_read_only(self): ...
def test_unknown_ref_and_bad_status_rejected(self): ...        # 400s
def test_programme_scoped_to_current_org(self): ...           # user in org A and B; switch to B -> GET programme is B's (null)
def test_mutations_are_audited(self): ...
def test_requires_sign_in(self): ...                          # 401
```

- [ ] **Step 2: Run** — expect failures.
- [ ] **Step 3: Implement** views with `require_http_methods` + `require_same_origin` (same style as `scanner/organizations.py`).
- [ ] **Step 4: Run** — expect PASS.
- [ ] **Step 5: Commit** `feat(regulatory): compliance programme API`.

---

### Task 6: Monthly schedules for verified assets

**Files:**
- Create: `scanner/regulatory/scheduling.py`
- Modify: `scanner/scheduler.py` (re-verify before executing a programme-linked schedule)
- Test: `scanner/test_regulatory_scheduling.py`

**Interfaces:**
- Consumes: `create_schedule`, `ScanSchedule`, `ProgrammeAsset`, `verify()`.
- Produces:
  - `ensure_schedule(pa: ProgrammeAsset, *, actor) -> ScanSchedule` — creates (or reactivates) one `ScanSchedule` owned by `actor`, `frequency="monthly"`, `profile="full"`, `authorized=True`, `authorization_reference=f"programme-{programme.id}-asset-{asset.id}"`; stores it on `pa.schedule`. Idempotent.
  - `remove_schedule(pa: ProgrammeAsset) -> None`.
  - In `scheduler.execute_schedule`: if the schedule is linked from a `ProgrammeAsset`, call `verify(asset)` first; on failure set schedule `status=paused`, `last_error="Domain verification failed: ..."`, and do not start a job.

- [ ] **Step 1: Failing tests**

```python
def test_ensure_schedule_is_idempotent(self): ...
def test_reverify_failure_pauses_schedule(self): ...   # mock verify -> ok False; execute_schedule returns None, status paused
def test_reverify_success_runs(self): ...              # mock verify ok -> AssessmentJob created
def test_non_programme_schedules_unchanged(self): ...  # verify not called
```

- [ ] **Step 2–4:** run (fail), implement, run (pass).
- [ ] **Step 5: Commit** `feat(regulatory): monthly scans for verified programme assets`.

---

### Task 7: Compliance page in the app

**Files:**
- Create: `frontend/src/pages/account/CompliancePage.tsx`, `frontend/src/pages/account/compliance/` (`Setup.tsx`, `AssetsPanel.tsx`, `Matrix.tsx`, `RegisterEditor.tsx`)
- Modify: `frontend/src/App.tsx` (route `account/compliance`), `frontend/src/pages/account/navigation.ts` (item "Compliance", icon `SealCheck`, under Workspace after "Scheduled scans"), `frontend/src/lib/api.ts`, `frontend/src/lib/types.ts`
- Build output: `static/spa` (rebuild with `cd frontend && npm run build`)

**Interfaces:**
- Consumes: Task 5 endpoints.
- Produces UI states:
  - No programme: setup card — framework (only CISD 2026), tier picker 1–5 with the institution types per tier from Annexure A (Tier 1: banks, ARB Apex, DEMIs, PSP Scheme, development finance; Tier 2: microfinance, leasing, PSP Enhanced, VASPs; Tier 3: community banks, digital credit; Tier 4: last-mile providers, FEBs, PSP Medium; Tier 5: PSP Standard, PFTSP), institution type. Viewers/members see "Ask an owner or admin to set this up".
  - Assets panel: list with verified / pending / failed, DNS and file instructions with copy buttons, "Check now" button, add-asset input.
  - Matrix: summary strip (sections, covered by VulnCult, current, overdue, register progress); table grouped by Part with columns §, requirement, coverage badge, status (automated status and/or register status), last evidence (link to report), next due; partial rows show the `not_covered` line under the title; filter chips (All, Needs action, VulnCult-covered, Register).
  - Register editor: side panel for a row — status select, owner select (org members), notes, last reviewed date, committee approval fields; save via PATCH.
  - Matrix rows link evidence to `/runs/<id>`.
- Layout must work at 375px without horizontal page scroll (table scrolls inside its card).

- [ ] **Step 1:** Add types and API methods; `npx tsc --noEmit -p .` passes.
- [ ] **Step 2:** Build the four components and the page; `npx tsc --noEmit -p .` passes.
- [ ] **Step 3:** Browser check against the local dev server: create programme (tier 2), add and verify an asset (local loopback asset verified via the file method using a served token), see matrix; edit a register row; check 375px width.
- [ ] **Step 4:** `npm run build`.
- [ ] **Step 5: Commit** `feat(compliance): Regulator Autopilot page — setup, assets, coverage matrix, register`.

---

### Task 8: Full verification

- [ ] **Step 1:** Run the full suite: `unset VV_ANALYTICS_ENABLED VV_VERIFY_SCOPE; python3 manage.py test scanner --parallel 1` — expect OK.
- [ ] **Step 2:** `python3 manage.py check` and `python3 manage.py makemigrations --check --dry-run` — expect no changes.
- [ ] **Step 3:** Commit any fixes. Report what remains for phase 2.

---

## Phases 2–4 (outline; each gets its own plan)

- **Phase 2 — Remediation:** `RemediationPolicy` per programme (days per severity + committee approval fields; "no approved policy" gap shown, suggested 7/30/90/180 labelled as suggestion); due dates on open findings of programme assets; verified closure when a later run shows the check passing, recorded in the ledger; extend `FindingException` with committee approval fields; overdue/approval email notifications; matrix remediation KPIs.
- **Phase 3 — Evidence and reporting:** private file storage (encrypted, per-org, ≤25 MB, PDF/images/office); evidence uploads on register rows with SHA-256; quarterly board report (deterministic facts → template narrative; draft → review → approved by a different person → ledger-signed PDF); examiner pack (PDF summary + JSON manifest, manifest fingerprint in ledger, withdrawable share link); provider licence details printed on packs.
- **Phase 4 — AI assists and Nigeria:** Claude-backed drafting behind org opt-in (facts-only input, figure references validated against computed facts); evidence classification suggestions with per-upload consent; gap assistant; CBN 2024 catalogue (`cbn-2024`); §122 coverage once chatbot testing exists; §128 via vendor evidence exchange.
