# Main Site Frontend Redesign — Design

Date: 2026-11-22

## Intent

The customer-facing site at `vulncult.fly.dev` currently reads as busy and "vibe coded": many overlapping content sections, a lime/near-black header, repetitive explanatory copy, and inconsistent dashboard cards. The goal is a restrained, official, clean site that feels like carefully built 2015–2017 enterprise software: simple typography, hairline borders, calm surfaces, real icons, and concise text.

The Django admin at `vulncult-admin.fly.dev` is a **separate deployment and interface**. `fly.toml` (`VV_SURFACE=site`) and `fly.admin.toml` (`VV_SURFACE=admin`) are mutually exclusive in `server/urls.py`. This work touches only the `site` surface's React source under `frontend/`. Do not edit `fly.admin.toml`, `server/admin*`, `scanner/admin*`, `templates/admin/`, `static/admin/`, or any Django admin code.

## Goals

- Give the public site and account dashboard one calm visual language: neutral blue-slate/grey with a single restrained brand accent.
- Reduce visible copy on the homepage and dashboard; keep one clear primary action per area.
- Use the existing Phosphor React icon library for interface icons; keep the existing logo image files as the only exempt assets.
- Add subtle glassmorphism (faint translucent panels, restrained blur/backdrop) without gradients, blobs, or multicolor decoration.
- Keep all current routes, data fetching, form behavior, reports, exports, and API functionality working.
- Make the account dashboard compact and consistent: one header, one stat-card style, tight navigation, fewer repeated notices.

## Non-goals

- No Django admin visual changes and no admin deployments.
- No redesign of backend APIs or scanner behavior.
- No new icon packages or hand-drawn decorative SVGs.
- No full rewrite of the React app or removal of routes.
- No changes to the existing logo artwork.

## Anti-goals

- Dark lime/black gaming aesthetic, multicolor gradients, oversized display headings, animated decorative scenes, and marketing-heavy repetition.
- Dense tooltips/banners that restate the page title or the same safety warning several times.
- Adding heavy shadows or neon glass effects that read as modern "AI-generated" UI.

## Constraints

- Existing stack: React 19, Vite, Tailwind 4, TanStack Query, react-router-dom 7, `@phosphor-icons/react`.
- There are substantial pre-existing uncommitted changes in the repo. Preserve them; work file-by-file and do not reset, stash, or broadly revert.
- Build verification must run from `frontend/` with the existing `npm run build` script (`tsc --noEmit && vite build`).
- Static build output lives in `static/spa/`; do not commit regenerated bundles unless explicitly asked.

## Approaches considered

1. **Refine React in place (chosen).** Keep Vite/React and rework the existing components' classes, copy, and shared tokens. Lowest risk and preserves behavior; chosen by the user.
2. **Rewrite public pages first.** A larger reset of public pages before the dashboard. More visual freedom, but higher risk of regressing the scan/report flows.
3. **Static prototype first.** Build a standalone HTML/CSS mockup for approval before porting. Good for choosing a look, but slower and does not directly update the deployed frontend.

## Design details

### Visual system (owner: public-shell agent, in `index.css`)

- Replace the warm/off-white and lime palette with a cool neutral scale: paper `#f6f8fa`, raised white, soft `#eef1f5`, ink `#1c2430`, secondary text `#5b6675`, hairline `#d8dee7`, navy `#16202c`.
- One brand accent: muted steel blue `#35586f` (adjust light/dark variants for contrast). No lime as a UI accent.
- Semantic severity/status colors remain functional but muted, used only on badges and state indicators.
- Keep Roboto as the base sans; avoid `font-display` display sizing. Headings use compact weights and normal tracking.
- Add small reusable utility classes for hairline cards, section labels, and subtle glass panels. Explicit shadows stay near-invisible; rely on 1px borders and spacing.
- Dark mode remains available through the existing toggle, using the same neutral system inverted.

### Public pages and shell (owner: public-shell agent)

- `Header`: replace the 46px near-black bar and lime CTA with a light, trimmed masthead; compact horizontal nav, subdued "New scan" button, search kept. Mobile menu uses the same neutral palette.
- `Footer`: condense link columns and remove the oversized brand statement; keep legal, cookie settings, and essential links.
- `HomePage`: reduce from eleven sections to a short sequence: hero with scan form, minimal proof line, concise coverage/pricing summary, short FAQ, and final CTA. Remove the star rating strip, five-card "only the beginning" grid, separate "core principles" grid, and repeated support band. Keep live data and scan behavior.
- Keep route paths and all scan/assessment state logic intact. Simplify only presentation and copy.

### Account dashboard (owner: dashboard agent)

- `AccountLayout`: simplify the sidebar to a short primary list; remove "Signed in as …" line; keep auth, verification/past-due notices, sign-out, and all existing routes.
- `OverviewPage`: one page header with the primary action; compact stat row; one activity panel and one compact findings/reports area. Trim descriptions and redundant banners while preserving important entitlement warnings.
- `Cards.tsx`: unify `Card`, `StatCard`, `Notice`, `CardHeader`, and empty states with the neutral system; no accent-colored stat card unless it carries a real status.
- Keep all data hooks, query keys, and loading/error behavior unchanged.

### Icons

- Continue using named imports from `@phosphor-icons/react` (e.g. `ShieldCheck`, `Files`, `Gauge`, `ArrowRight`) rather than emoji, glyphs, new SVG files, or the admin's local Phosphor assets.
- The existing logo PNGs are the only exempt visual assets.

## Parallel work division

- **Agent A — public shell and pages:** `frontend/src/index.css`, `frontend/src/components/layout/Header.tsx`, `Footer.tsx`, `frontend/src/pages/HomePage.tsx`, and public shared UI primitives only if necessary.
- **Agent B — account dashboard:** `frontend/src/pages/account/AccountLayout.tsx`, `OverviewPage.tsx`, `frontend/src/components/account/Cards.tsx`, and `frontend/src/pages/account/AccountCharts.tsx` only if needed for visual consistency.

Agents must not edit each other's files or any admin/backend path. After both finish, the coordinator reviews diffs for file conflicts, runs the frontend build, and reports results.
