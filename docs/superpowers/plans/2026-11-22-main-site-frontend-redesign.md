# Main Site Frontend Redesign Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Refresh the customer-facing React frontend at `vulncult.fly.dev` into a restrained, official, 2015–2017-style interface with neutral colors, concise copy, real icons, and a clean account dashboard.

**Architecture:** Two isolated agents edit non-overlapping sets of React source files. Agent A owns the public shell/pages and shared visual tokens; Agent B owns the account dashboard. Both preserve all routes, data fetching, and interaction behavior; only presentation and copy change.

**Tech Stack:** React 19, Vite 8, Tailwind CSS 4, TanStack Query 5, react-router-dom 7, `@phosphor-icons/react` 2.

**Spec:** `docs/superpowers/specs/2026-11-22-main-site-frontend-redesign-design.md`

## Global Constraints

- Touch only `frontend/` source files listed in this plan. Do **not** edit `fly.admin.toml`, `server/`, `scanner/`, `templates/admin/`, `static/admin/`, or any Django admin/backend file.
- Preserve all pre-existing uncommitted work. Do not reset, stash, or broadly revert.
- Use named imports from `@phosphor-icons/react` for interface icons. Keep the existing logo image files; no new icon packages or decorative SVG files.
- Palette: neutral blue-slate/grey, muted steel-blue accent (`#35586f` light base), hairline borders, no lime UI accent, no multicolor gradients or decorative blobs.
- Keep every route, query key, API call, form action, and report/export behavior intact.
- Do not regenerate or commit `static/spa/` build artifacts unless explicitly asked.
- Fonts: keep Roboto; avoid oversized `font-display` headings.

## Review Focus

- **Header search and mobile navigation still work in the new palette.** Test: run `npm run build`; manually verify the `role="search"` form and menu `aria-expanded` remain in `frontend/src/components/layout/Header.tsx`.
- **Homepage scan form retains all state transitions and navigation.** Test: `npm run build` and confirm `ScanForm`, `ScanProgressScreen`, `verify`/`createAssessment` mutations, and `/runs/:id` navigation remain in `HomePage.tsx`.
- **Dashboard auth/entitlement notices are not accidentally removed.** Test: `npm run build` and confirm `email_verified`, `past_due`, `FreeOnboarding`, and `LockedNotice` branches remain in `AccountLayout.tsx`/`OverviewPage.tsx`.
- **Dark mode remains usable.** Test: `npm run build` and check `.dark` token overrides in `index.css` plus the existing `ThemeToggle` button.
- **No agent edits overlap or admin files.** Test: `git diff --name-only` after both agents; every path must be in the assigned lists above and none may contain `admin`.

---

### Task 1: Agent A — public shell and shared visual system

**Files:**
- Modify: `frontend/src/index.css`
- Modify: `frontend/src/components/layout/Header.tsx`
- Modify: `frontend/src/components/layout/Footer.tsx`
- Modify: `frontend/src/components/ui/Button.tsx`
- Modify: `frontend/src/components/ui/SectionHeading.tsx`
- Modify: `frontend/src/components/ThemeToggle.tsx` (class names only)
- Modify: `frontend/src/pages/HomePage.tsx`
- No tests added (frontend has no unit-test harness; `npm run build` is the gate)

**Interfaces:**
- Consumes: existing `api`, `ScanForm`, `ScanProgressScreen`, `Container`, `ButtonLink`, `ButtonAnchor`, `Logo`, `SectionHeading`, `cn`, and query keys already used by these files.
- Produces: CSS tokens (`--canvas`, `--surface`, `--surface-soft`, `--surface-raised`, `--ink`, `--muted`, `--line`, `--navy-*`, `--brand-*`) and Tailwind theme colors unchanged in name but new in value, so Agent B's files can use `bg-canvas`, `border-line`, `text-ink`, `text-muted`, `bg-brand-500`, and `bg-surface-soft` without imports.

- [ ] **Step 1: Replace the color system and typography in `frontend/src/index.css`**

  In `:root` and `.dark`, keep every existing CSS variable name but set cool neutral values: `--canvas: #f6f8fa`, `--surface: #ffffff`, `--surface-soft: #eef1f5`, `--surface-raised: #ffffff`, `--ink: #1c2430`, `--muted: #5b6675`, `--line: #d8dee7`, `--navy-900: #16202c`; muted steel-blue brand scale around `#35586f` (e.g. 50 `#eef3f6`, 100 `#d9e5ec`, 200 `#b7ced9`, 300 `#89acbd`, 400 `#5b839a`, 500 `#35586f`, 600 `#2b4a5e`, 700 `#223c4d`); keep a dark-mode variant with sufficient contrast. Keep severity/status variables semantic and muted; remove lime from general UI use (it may remain only as a legacy token if referenced elsewhere, but not in buttons/header). Keep `@font-sans` on Roboto; keep `@layer base`, `prose-docs`, and reduced-motion rules. Add small reusable classes `.surface-card` (1px border, subtle translucency, near-zero shadow) and `.glass-panel` (faint translucent background + small `backdrop-filter: blur(8px)`) if useful; do not add gradients.

- [ ] **Step 2: Restyle buttons and shared headings**

  In `frontend/src/components/ui/Button.tsx`, change `variants.primary` to use `bg-brand-600 text-white hover:bg-brand-700` (or equivalent neutral steel fill) and remove lime; keep all variant names, sizes, exports (`buttonClass`, `Button`, `ButtonLink`, `ButtonAnchor`), and focus ring behavior. In `frontend/src/components/ui/SectionHeading.tsx`, reduce heading sizes/weight to compact `text-[1.05rem] sm:text-[1.2rem] font-semibold tracking-normal`; keep `eyebrow`, `description`, `align`, `action`, and `className` props. In `frontend/src/components/ThemeToggle.tsx`, change only the hardcoded dark-on-white classes to use `border-line bg-surface/70 text-muted` and a brand focus ring; keep icons, state, and storage logic.

- [ ] **Step 3: Rebuild the public header and footer presentation**

  In `frontend/src/components/layout/Header.tsx`, keep `primaryNavigation`, `isActivePath`, `navLinkClass`, `submitSearch`, query hooks, mobile menu state, `role="search"`, `aria-expanded`, `aria-controls`, and all links. Replace the sticky near-black 46px bar and lime CTA with a light neutral masthead (`bg-canvas/90 backdrop-blur`, `border-b border-line`, height ~56px), subdued active underline in `brand-600`, and a flat `ButtonLink` primary for "New scan". Mobile menu and overlay use the same neutral palette. In `frontend/src/components/layout/Footer.tsx`, keep all link groups and `openCookieSettings`, but reduce padding from `py-14` to ~`py-8`, remove the large "Authorized testing only" badge, and use compact neutral text.

- [ ] **Step 4: Cut homepage sections and copy while preserving behavior**

  In `frontend/src/pages/HomePage.tsx`, keep all imports/state/mutations/query hooks that drive scanning and navigation; remove unused imports after deleting sections. Keep the hero `id="scanner"` with `ScanForm` and `ScanProgressScreen`; keep one compact live-data panel (advisory totals/modules), a slim trust/proof line, coverage summary, pricing strip, and FAQ. Delete the star-rating strip, the five-card "VulnCult is only the beginning" grid, the separate "Core principles" grid, the support band, and the long "three reasons" section. Merge redundant headings so no two consecutive sections say the same thing. Use `surface-card`/`glass-panel` and hairline dividers rather than multicolor blocks. Keep `fallbackPlans()`, `planPath()`, `handleRun`, `handleQueue`, and job lifecycle intact.

- [ ] **Step 5: Verify Agent A**

  Run: `cd /home/astra/Desktop/vulncult/frontend && npm run build`
  Expected: PASS with no TypeScript errors and no unresolved imports. Then run `git diff --name-only` and confirm only Agent A's assigned files changed. Do not commit; the coordinator integrates both agents.

---

### Task 2: Agent B — account dashboard

**Files:**
- Modify: `frontend/src/pages/account/AccountLayout.tsx`
- Modify: `frontend/src/pages/account/OverviewPage.tsx`
- Modify: `frontend/src/components/account/Cards.tsx`
- Modify: `frontend/src/pages/account/AccountCharts.tsx` (visual consistency only)
- No tests added (frontend has no unit-test harness; `npm run build` is the gate)

**Interfaces:**
- Consumes: the CSS tokens produced by Task 1 by name (`canvas`, `surface`, `surface-soft`, `ink`, `muted`, `line`, `brand-500/600/700`, `navy-900`), `api.accountAnalytics`, `useAccount`, `ButtonLink`, `Breadcrumb`, `TrendChart`, and all existing types.
- Produces: unchanged exported components (`AccountLayout`, `useAccount`, `AccountContextValue`, `AccountOverviewPage`, `Card`, `CardHeader`, `StatCard`, `Notice`, `Table`, `EmptyState`, `CardList`, `LockedNotice`, `SuccessIcon`, `TrendChart`, `SeveritySplit`, `PostureGauge`) with the same prop names and semantics.

- [ ] **Step 1: Unify dashboard primitives in `Cards.tsx`**

  Keep all exported names and props. Replace `rounded-lg` with tighter `rounded-sm`/`rounded`, remove colored notice backgrounds in favor of neutral `bg-surface` with a small semantic left border/icon for `warning`/`danger`; keep `role="alert"` for danger and `role="status"` otherwise. `StatCard` must use one appearance for all instances (remove the special `accent` color treatment, but keep the prop accepted for compatibility); keep `meter` behavior. Keep `Table`, `CardList`, `EmptyState`, `LockedNotice`, and `SuccessIcon` APIs unchanged.

- [ ] **Step 2: Simplify the account shell in `AccountLayout.tsx`**

  Keep auth/session queries, `AuthPanel`, `AccountSkeleton`, verification notice, past-due notice, logout mutation, `useAccount`, and `Outlet` context. Trim sidebar groups into one compact primary list (Overview, New assessment, Reports, Findings, Assets, Integrations, Settings) plus existing secondary routes reachable from within pages; keep every `NavLink` route reachable somewhere, including mobile navigation. Remove the "Signed in as …" line and the duplicate "VulnCult.com" link if redundant. Reduce repeated explanatory copy in `AuthPanel` to one line; keep Google/GitHub placeholders disabled state and consent logic unchanged. Apply the neutral palette and hairline borders. Do not change query keys or navigation effects.

- [ ] **Step 3: Condense the overview page**

  In `frontend/src/pages/account/OverviewPage.tsx`, keep `FreeOnboarding`, `OverviewSkeleton`, `AnalyticsError`, query hooks, and all data fields currently displayed. Reduce to one `PageHeader` with a single primary "New assessment" action; remove the redundant `Breadcrumb` that repeats the title; keep one compact 30/90-day period control. Keep the four stat cards, scan-activity card, priority-findings list, and recent-reports list, but shorten descriptions and helper text. Keep `LockedNotice` for free preview. Use only the shared card primitives for surfaces.

- [ ] **Step 4: Align chart colors and verify Agent B**

  In `frontend/src/pages/account/AccountCharts.tsx`, keep all exports and data logic; change only chart stroke/fill colors and legend styling to use the neutral steel-blue and semantic severity tokens from the spec. Run: `cd /home/astra/Desktop/vulncult/frontend && npm run build`
  Expected: PASS with no TypeScript errors. Then run `git diff --name-only` and confirm only Agent B's assigned files changed. Do not commit; the coordinator integrates both agents.

---

### Task 3: Coordinator integration and verification

**Files:**
- Review only: all files modified by Tasks 1 and 2
- No code changes expected unless a conflict or build failure is found

- [ ] **Step 1: Check for overlapping edits and admin changes**

  Run: `cd /home/astra/Desktop/vulncult && git diff --name-only`
  Expected: no path contains `admin`, `fly.admin.toml`, `server/`, `scanner/`, `templates/`, or `static/`. If an overlap exists, resolve by inspection before building.

- [ ] **Step 2: Run the full frontend build**

  Run: `cd /home/astra/Desktop/vulncult/frontend && npm run build`
  Expected: PASS (`tsc --noEmit && vite build` completes). If it fails, identify the owning agent's task and fix minimally without touching the other agent's files.

- [ ] **Step 3: Spot-check behavior and report**

  Confirm by reading the final diff: `Header` search/mobile menu handlers remain; `HomePage` scan mutations and navigation remain; `AccountLayout` auth and notice branches remain; all exported component names remain. Report the changed file list, build result, and any pre-existing uncommitted files that were intentionally left alone. Do not commit unless the user asks.
