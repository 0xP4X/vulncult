# Corporate Frontend Polish — Design Addendum

Date: 2026-11-23

## Intent

The current redesign removed the loud, inconsistent old visual language, but it still needs a final craft pass. The user asked for polish, responsibility, cleanliness, pure modernization, correct adjustments and orientations, and a mature corporate-level frontend. The goal is a calm, trustworthy security product that feels deliberately designed rather than decorated.

The Django admin at `vulncult-admin.fly.dev` is a separate deployment and interface. Do not edit admin/backend code or deployment config for this work.

## Design direction (chosen)

**Modern enterprise console, quiet by default.** Keep the restrained neutral palette from the earlier redesign, but make every page obey a single corporate design system: clear hierarchy, predictable spacing, aligned layouts, restrained iconography, and polished responsive behavior.

This supersedes the literal 2015–2017 styling instruction. The target is modern corporate software with enterprise maturity: credible, clean, and precise — not nostalgic, flashy, or AI-looking.

## Goals

- Establish one system for page headers, cards, tables, forms, notices, and navigation.
- Use an 8px spacing rhythm and consistent alignment across all public and account pages.
- Make the account area feel like a real operations console: compact, scannable, and predictable.
- Polish the scan flow so it reads as the primary product action without marketing noise.
- Ensure all layouts adapt cleanly from mobile to wide desktop.
- Keep icons only where they aid orientation: dashboard navigation, section headers, status/notice contexts. Public pages remain mostly text-first.
- Preserve all routes, data behavior, form actions, and API functionality.

## Non-goals

- No Django admin changes.
- No backend behavior changes.
- No new icon package or decorative SVG system.
- No multicolor gradients, neon glass, oversized typography, or dense marketing sections.
- No wholesale rewrite of React architecture.

## Visual system

### Palette

- Canvas: `#f6f8fa`
- Surface: `#ffffff`
- Surface soft: `#eef1f5`
- Ink: `#1c2430`
- Muted: `#5b6675`
- Line: `#d8dee7`
- Primary: muted steel blue (`#35586f` family)
- Dark mode: same neutral system inverted, with light text tokens and dark button fills.
- Severity/status colors remain semantic and muted; they do not become decorative.

### Typography

- Roboto throughout.
- Page titles: 18–22px, semibold, tight but normal tracking.
- Section titles: 14–16px, semibold.
- Body: 13–14px, line-height 1.5–1.6.
- Labels/meta: 11–12px, medium/semibold with restrained tracking.
- Avoid oversized display type except the public homepage hero.

### Layout and spacing

- Use 8px rhythm: 8, 16, 24, 32, 48px.
- Consistent page shell: header, breadcrumb/eyebrow when needed, title, description, actions, content.
- Cards use 1px borders, 4–6px radius, no heavy shadows.
- Forms use consistent label/input/helper spacing and clear error placement.
- Tables use compact row heights, muted headers, aligned numeric columns, and horizontal scroll on small screens.
- Account shell uses a stable 220–240px sidebar on desktop and a compact horizontally scrollable nav on mobile.

### Orientation and alignment

- Primary content aligns to a shared grid; no drifting widths between pages.
- Buttons and actions align to the right of page headers or form footers, never arbitrarily.
- Status badges align with row titles; secondary metadata stays beneath or to the right, consistently.
- All icons are 14–18px, muted, and paired with text labels.

### Glassmorphism

Use sparingly: translucent header and one hero/scan panel surface at most. Keep backdrop blur subtle (6–10px). Do not apply glass to dense tables, long forms, or account lists.

### Icons

- Existing Phosphor React icons only.
- Dashboard navigation: line icons.
- Stat cards and section headers: optional line icons.
- Notices: semantic line icons.
- Public pages: minimal, text-first; no icon spam.
- Logo remains the only exempt image asset.

### Loaders

Keep the current 3–4 breathing CSS dots for page and action loading states. No SVG loaders.

## Page-specific direction

### Public site

- Homepage: hero + scan panel, concise proof strip, compact coverage/pricing, short FAQ, final CTA.
- Remove intelligence statistics from homepage.
- Header: light/neutral, compact, clear active state, theme toggle, sign-in, primary scan action.
- Footer: compact, corporate, legal links intact.

### Account dashboard

- Overview: one page header, stat row, activity, priority fixes, recent reports.
- Navigation: icons + text, consistent active state.
- Notices: icons only for verification/payment/status.
- Tables: compact and aligned; avoid visual noise.

### New assessment

- Clean header with icon + title + one helper line.
- Main form panel centered in the content grid.
- Secondary recent-targets panel compact; no long explanatory sections or sales cards.
- Progress remains text-first with the breathing-dot language.

### Authentication

- Narrow centered cards.
- Plain text provider buttons.
- Consistent labels, inputs, helper text, and errors.
- No illustration, decorative panel, or excessive copy.

## Approaches considered

1. **Polish current React system (chosen).** Apply a corporate design specification over the current implementation. Lowest risk, preserves behavior and deployed structure.
2. **Component library migration.** Replace shared components with a new design system package. Higher consistency ceiling but much larger migration and regression risk.
3. **Static mockup first.** Build a standalone prototype for approval before applying. Better visual exploration but slower and disconnects from the real app.

## Implementation left to builder

- Apply the visual system in `frontend/src/index.css` and shared UI primitives.
- Normalize page headers, spacing, cards, forms, tables, and notices across all frontend pages.
- Polish account dashboard and New Assessment page according to this addendum.
- Verify with frontend build, desktop/mobile screenshot review, and targeted checks that no admin/backend files changed.
