# Corporate Frontend Polish Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Apply a corporate-grade design system polish across the customer-facing React frontend while preserving all routes and behavior.

**Architecture:** The work is organized into three isolated slices: shared visual primitives and public pages, account console and auth surfaces, then coordinator verification. The implementation refines existing components and CSS rather than introducing a new component library or architecture.

**Tech Stack:** React 19, Vite 8, Tailwind CSS 4, TanStack Query, react-router-dom, Phosphor React icons.

**Spec:** `docs/superpowers/specs/2026-11-23-corporate-frontend-polish-design.md`

## Global Constraints

- Touch only `frontend/src` and design docs in `docs/superpowers`. Do not edit backend, Django admin, deployment configs, or `static/`.
- Do not change routes, query keys, API calls, form actions, report/export behavior, auth flow, or scan behavior.
- Palette: Canvas `#f6f8fa`, Surface `#ffffff`, Surface soft `#eef1f5`, Ink `#1c2430`, Muted `#5b6675`, Line `#d8dee7`, Primary steel blue `#35586f` family.
- Typography: Roboto; page titles 18–22px semibold; section titles 14–16px semibold; body 13–14px with 1.5–1.6 line height; labels/meta 11–12px.
- Spacing: 8px rhythm using 8, 16, 24, 32, 48px.
- Cards: 1px borders, 4–6px radius, no heavy shadows.
- Glass only in header and one hero/scan panel; blur 6–10px.
- Icons: existing Phosphor icons only; dashboard navigation, section headers, and notices may use 14–18px muted line icons paired with text; public pages remain mostly text-first.
- Loaders remain 3–4 breathing CSS dots; no SVG loaders.
- Dark mode must keep text links legible and button fills dark.
- Verification: `npm run build --prefix frontend`; desktop and mobile screenshot review; confirm no admin/backend/static changes.

## Review Focus

- **Mobile horizontal overflow or cramped layouts.** Check: screenshots at 390px; form fields, tables, and nav must fit or scroll intentionally.
- **Header/actions misalignment between pages.** Check: PageHeader and account page headers use consistent padding and action placement.
- **Dark theme logo and contrast.** Check: header/footer use `Logo tone="auto"`; dark text tokens stay light; button fills stay dark.
- **Icon overuse or emoji regression.** Check: `grep -R "@phosphor-icons/react" frontend/src`; no emoji; dashboard icons only in owned places.
- **Behavior regressions during visual cleanup.** Check: verify scan mutations, auth mutations, sorting/filtering, and navigation handlers remain in the diff.

---

### Task 1: Shared visual system and public shell

**Files:**
- Modify: `frontend/src/index.css`
- Modify: `frontend/src/components/layout/Header.tsx`
- Modify: `frontend/src/components/layout/Footer.tsx`
- Modify: `frontend/src/components/ui/Button.tsx`
- Modify: `frontend/src/components/ui/Container.tsx`
- Modify: `frontend/src/components/ui/PageHero.tsx`
- Modify: `frontend/src/pages/HomePage.tsx`
- Modify: `frontend/src/pages/PricingPage.tsx`
- Modify: `frontend/src/pages/ModulesPage.tsx`
- Modify: `frontend/src/pages/IntelligencePage.tsx`
- Other public pages may be touched only if required for alignment or spacing.

**Interfaces:**
- Consumes: existing query hooks, routes, `ScanForm`, `Button`, `Container`, `Logo`.
- Produces: CSS tokens and utility classes used by account pages: `--canvas`, `--surface`, `--surface-soft`, `--ink`, `--muted`, `--line`, `--brand-*`, `.surface-card`, `.glass-panel`, `.panel-soft`, `.breathing-dots`; shared button/page header styles.

- [ ] **Step 1: Normalize design tokens and shared primitives**

  In `index.css`, keep the existing palette names and set values exactly to the spec palette. Normalize heading/body/meta sizes to the spec ranges. Ensure cards use 1px borders and 4–6px radius with no heavy shadows, glass is limited to header/hero surfaces, and the 3–4 breathing dots remain. Keep global reduced-motion.

  In `Button.tsx`, `Container.tsx`, and `PageHero.tsx`, align button heights to 32/36/40px, container gutters to 16/24/32px, and page hero spacing to the 8px rhythm. Keep exports and props unchanged.

- [ ] **Step 2: Polish public shell**

  In `Header.tsx`, keep the 56px light neutral masthead, active underline, search, theme toggle, sign-in, mobile menu, and `Logo tone="auto"`. Tighten vertical and horizontal alignment; primary action remains a compact steel button.

  In `Footer.tsx`, keep all legal/resource links and cookie settings, use compact columns, `Logo tone="auto"`, and consistent 24/32px spacing.

- [ ] **Step 3: Polish homepage and primary public pages**

  In `HomePage.tsx`, keep the current concise sequence and no intelligence statistics. Improve hierarchy: one compact hero heading, scan panel, short proof strip, concise coverage/pricing, short FAQ, final CTA. Ensure the scan panel has subtle glass/translucency and strong alignment.

  In `PricingPage.tsx`, `ModulesPage.tsx`, and `IntelligencePage.tsx`, normalize page headers, card spacing, table/card alignment, and CTA placement without changing data behavior.

- [ ] **Step 4: Verify Task 1**

  Run `npm run build --prefix frontend`. Capture desktop and mobile screenshots locally if a dev server is available. Confirm no admin/backend/static source changes in `git diff --name-only`.

---

### Task 2: Account console, auth, and scan flow polish

**Files:**
- Modify: `frontend/src/pages/account/AccountLayout.tsx`
- Modify: `frontend/src/pages/account/OverviewPage.tsx`
- Modify: `frontend/src/pages/account/NewAssessmentPage.tsx`
- Modify: `frontend/src/pages/account/CheckoutPage.tsx`
- Modify: `frontend/src/pages/account/PasswordResetPage.tsx`
- Modify: `frontend/src/pages/account/VerifyEmailPage.tsx`
- Modify: `frontend/src/components/account/Cards.tsx`
- Modify: `frontend/src/components/account/DashboardIcon.tsx`
- Modify: `frontend/src/components/ScanForm.tsx`
- Other account pages may be touched only for spacing, table alignment, or page-header consistency.

**Interfaces:**
- Consumes: CSS tokens and shared exports from Task 1.
- Produces: unchanged exports for `AccountLayout`, `useAccount`, account pages, `Card`, `CardHeader`, `StatCard`, `Notice`, `Table`, `EmptyState`, `CardList`, `LockedNotice`, `DashboardIcon`, `ScanForm`.

- [ ] **Step 1: Polish account shell and shared account primitives**

  In `AccountLayout.tsx`, keep 220–240px sidebar on desktop with icon+text navigation and compact horizontally scrollable nav on mobile. Align user/plan card, verification/payment notices, and `<Outlet />` container to the same grid. Keep all auth/session logic.

  In `Cards.tsx`, normalize `PageHeader`, `Card`, `CardHeader`, `StatCard`, `Notice`, table elements, and empty states to the 8px rhythm. Keep `DashboardIcon` usage muted and paired with text. Keep all exports/props.

- [ ] **Step 2: Polish dashboard and account pages**

  In `OverviewPage.tsx`, enforce one page header, four-stat row, activity panel, priority fixes, and recent reports with consistent spacing. Remove redundant copy where safe.

  In remaining account pages, adjust only layout, spacing, alignment, and table compactness. Preserve all query keys, filters, tabs, exports, mutations, and dialogs.

- [ ] **Step 3: Polish auth and New Assessment**

  In `AuthPanel` inside `AccountLayout.tsx`, `PasswordResetPage.tsx`, `VerifyEmailPage.tsx`, and `CheckoutPage.tsx`, use narrow centered cards, plain provider buttons, consistent labels/inputs/helper text/errors, and no decorative panels. Keep all behavior.

  In `NewAssessmentPage.tsx`, keep the clean header, main form panel, and compact recent-targets panel. Ensure no long explanatory sections or sales cards return.

  In `ScanForm.tsx`, keep the compact assessment panel and three-step strip; tighten alignment and copy only. Keep all validation and mutation behavior.

- [ ] **Step 4: Verify Task 2**

  Run `npm run build --prefix frontend`. Confirm account routes, auth buttons, scan form, and recent-target reuse handlers remain in the diff. Confirm no emoji, no new SVG, and icons only where paired with text.

---

### Task 3: Coordinator verification and release preparation

**Files:**
- Review only: all files touched by Tasks 1 and 2.

- [ ] **Step 1: Build and audit**

  Run:
  - `npm run build --prefix frontend`
  - `grep -R "📊\\|🚨\\|🔒\\|⚠️" frontend/src --include='*.tsx'`
  - `grep -R "<svg" frontend/src --include='*.tsx'`
  - `git diff --name-only`

  Expected: build PASS; no emoji matches; SVG only in data-chart components; changed paths limited to `frontend/src` and design docs.

- [ ] **Step 2: Visual review**

  With the local dev server if available, review homepage, account overview, new assessment, auth, pricing/docs, and one table-heavy account page at desktop and mobile sizes. Check alignment, spacing, table overflow, dark-mode logo, and contrast.

- [ ] **Step 3: Report**

  Report changed files, verification results, and any remaining issues. Do not commit or deploy unless asked.
