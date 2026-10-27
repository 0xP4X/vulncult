# Design system

VulnCult uses a calm, evidence-first interface: dense enough for operators, restrained enough for buyers. The scanner must feel deterministic and auditable, not theatrical.

## Principles

1. **Evidence over decoration.** Findings, severity, status and limitations are visually primary. Illustration and motion never imply a result the scanner did not observe.
2. **One action per surface.** A page should make the next safe action obvious. Destructive actions are isolated, confirmed and visually distinct.
3. **Calm defaults.** Use neutral surfaces and generous spacing. Reserve brand orange for action, focus and selected state, not for severity.
4. **Honest states.** Loading, empty, degraded, preview, payment-unavailable and error states explain what happened and what to do next.
5. **Accessible by construction.** Maintain contrast, visible focus rings, semantic headings, labelled controls and keyboard paths.

## Foundations

### Color

Tokens live in the shared stylesheet and are exposed to Tailwind through `@theme inline`.

| Token | Light | Dark | Use |
| --- | --- | --- | --- |
| `--canvas` | `#f6f8fa` | `#0c1118` | Page background |
| `--surface` | `#ffffff` | `#121924` | Cards and panels |
| `--surface-soft` | `#eef2f6` | `#171f2c` | Secondary panels |
| `--ink` | `#101828` | `#f3f5f8` | Primary text |
| `--muted` | `#5b6675` | `#9aa4b2` | Secondary text |
| `--line` | `#e1e6ec` | `#243040` | Borders |
| `--brand-500` | `#e8512e` | `#f2623d` | Primary action and focus |
| `--navy-900` | `#0e1a2b` | `#0e1a2b` | Featured dark surfaces |

Severity uses the standard Tailwind red, amber, emerald and slate families. Do not use brand orange for severity because it conflicts with action affordance.

### Typography

- One family: Inter Variable, loaded through `@fontsource-variable/inter`.
- `font-display` is used for headings; body copy uses the same family with normal weight.
- Display sizes are fluid and capped with `text-balance` where headings wrap.
- Eyebrows are uppercase, 0.68-0.72rem, bold, with generous tracking.
- Code, identifiers and hashes use the monospace stack where available.

### Spacing and shape

- Base rhythm is 4px; common gaps are 8, 12, 16, 20, 24, 32 and 48px.
- Radius: 4px controls, 6px inputs, 8px cards, full radius for avatars and status dots.
- Shadows are subtle: `shadow-soft` for panels, `shadow-card` for focused cards, never as a substitute for borders.
- Page width is controlled by `Container`; do not introduce one-off max widths.

### Motion

- `fade-up` for first-load content, `fade-in` for overlays, `pulse-soft` only for live or skeleton states.
- Motion must not delay comprehension. Respect reduced-motion preferences when adding new animations.

## Components

- **Buttons:** primary uses brand orange; secondary uses surface and border; ghost is text-only. Destructive actions use red and are never the default focus.
- **Cards:** one border, one shadow level, 20-28px padding. Featured pricing cards may invert to navy.
- **Forms:** labels above inputs, 36-44px control height, error text directly below the field, never color-only.
- **Tables:** use the `.table-scroll` wrapper for overflow; numeric values align consistently; headers are short.
- **Badges:** status and plan badges are compact, uppercase, and never the only indicator of state.
- **Feedback:** success uses emerald, error uses red, warning uses amber. Include a role (`status` or `alert`) and an action when recovery is possible.
- **Report views:** severity, status, evidence, recommendation and limitations must remain distinct. Preview redaction must be explicit, not disguised as missing data.

## Content

- Prefer concrete nouns and verbs: "Run assessment", "Revoke key", "Download PDF".
- State the consequence before a destructive action.
- Do not promise security outcomes. Use "observed", "not observed", "could not complete" and "requires manual verification".
- Put limits next to claims: preview counts, scan cadence, module coverage and export restrictions.

## Accessibility

- Target WCAG 2.2 AA contrast for text and interactive states.
- Every icon-only control needs an accessible name.
- Preserve a visible `:focus-visible` ring; do not remove outlines.
- Support keyboard-only use for dialogs, menus, forms and report actions.
- Use `aria-invalid` and described-by text for validation errors.
- Test at 320px width and 200% zoom. Avoid horizontal scrolling except for data tables.

## Report and dashboard conventions

- Risk order: critical, high, medium, low, info.
- Show counts as "findings" only when backed by evidence; otherwise use "checks" or "indicators".
- Every locked or preview state names the plan requirement and the upgrade path.
- Empty states say whether the absence is expected or a coverage gap.
- Exports and briefs must identify the report schema version and generation time.

## Implementation notes

- Prefer existing components in the shared UI kit over new primitives.
- Use Tailwind tokens, not raw hex values, in application code.
- Keep dark-mode variants paired with every new surface and border.
- Update this document when a token, component pattern or report convention changes.
