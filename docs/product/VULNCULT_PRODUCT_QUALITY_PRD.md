# VulnCult Product Quality PRD — Trust, Clarity, and Speed

Status: Draft
Date: 2026-11-26
Owner: VulnCult Product & Engineering

## Vision

Make VulnCult feel like a serious security operations product: fast, precise, calm, and credible. The product should communicate trust through correctness and restraint, not decoration or volume of copy.

## Problem

The current site has credible functionality, but the experience has been unstable: repeated visual direction changes, slow API responses, stale deployments, confusing session behavior, and pages that appear empty when backend data is absent. These issues reduce trust in a security product.

## Goals

- Every public and authenticated page loads predictably and says what it does in one glance.
- Auth, scan, intelligence, reports, and account management work without surprising the user.
- A consistent visual system governs typography, spacing, icons, motion, empty states, and error states.
- The product feels distinctive but enterprise-grade: restrained, dense where useful, spacious where important.
- Production changes are verified in a real browser and with automated tests before being considered done.

## Non-goals

- No redesign for novelty alone.
- No decorative gradients, excessive animation, or generic startup marketing language.
- No Django admin redesign as part of this product-quality pass.
- No new frontend framework or component library.

## User stories

### Story 1 — Trustworthy first impression

As a security buyer, I want the homepage to explain the product in one clear sentence and let me start a scan immediately, so I can evaluate the product without reading marketing copy.

Acceptance criteria:
- One primary action above the fold.
- Scan form is the centerpiece.
- No intelligence statistics on the homepage.
- Header uses correct theme icon and does not show a redundant "New scan" CTA while on the homepage.
- Desktop and mobile rendered layouts pass screenshot review.

### Story 2 — Reliable sign-in and account continuity

As a returning user, I want my session to persist when I navigate between public and account pages, so I do not repeatedly sign in.

Acceptance criteria:
- Login, register, logout, and session endpoints pass automated tests.
- Browser session persists across homepage → account → other pages → account.
- Transient API failures do not immediately flip authenticated UI to signed-out when cached session data exists.
- No real credentials or secrets are stored in the repository.

### Story 3 — Useful intelligence page

As a security analyst, I want the intelligence page to show authentic, current advisory data quickly, so I can use it as a trusted reference.

Acceptance criteria:
- Data comes from authentic NVD, CISA KEV, and FIRST EPSS sources.
- Empty states are explicit and useful, not blank.
- Advisory listing API returns stable stats and completes quickly.
- No fake or invented advisories.

### Story 4 — Clean account console

As a customer, I want a compact dashboard with clear navigation and consistent icons, so I can manage assessments, findings, reports, and billing without hunting.

Acceptance criteria:
- Sidebar navigation uses matched line icons and text.
- New assessment page has one form panel and one compact recent-targets panel.
- Tables and cards align to one grid.
- Mobile navigation and forms have no horizontal overflow.

## Design system directions

- Direction: "modern enterprise console, quiet by default".
- Typography: use a distinctive but restrained type pairing rather than generic Inter/Roboto where feasible. Keep headings precise and body highly legible.
- Color: canvas `#f6f8fa`, surface `#ffffff`, ink `#1c2430`, muted `#5b6675`, line `#d8dee7`, steel blue primary `#35586f`. Semantic colors only for severity/status.
- Spacing: 8px rhythm.
- Shape: 4–6px radii, hairline borders.
- Motion: one deliberate page/loader rhythm; breathing dots for loaders; no decorative motion.
- Icons: Phosphor line icons, 14–18px, muted, paired with labels where navigation matters.
- Graphics: use product-relevant diagrams, charts, and the existing logo only. No decorative AI-looking blobs or neon gradients.

## Success metrics

- Largest public API p95 < 1s where external data is not fetched.
- Browser console has no CSP, missing chunk, or uncaught JS errors on core flows.
- Core backend suite green.
- Production deploy uses explicit source path and production frontend build mode.
- Auth flow verified live after every release.

## Immediate priorities (MoSCoW)

### Must have
- Reliable deploy path and production build mode.
- Session persistence.
- Working scan endpoint.
- Authentic advisory data.
- Theme icon and context-aware header CTA.
- No stale/missing frontend chunks.

### Should have
- Distinctive typography.
- Polished empty states.
- Better intelligence data coverage and freshness.
- HCI review of account forms and tables.

### Could have
- Product diagrams on public pages.
- Controlled page-load reveal motion.
- More complete advisory enrichment and KEV/EPSS display.

### Won't have
- Purple gradients, oversized marketing sections, decorative SVG scenes, or a full component library migration.
