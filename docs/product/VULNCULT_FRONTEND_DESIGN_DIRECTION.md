# VulnCult Frontend Design Direction

## Subject

VulnCult is a security assessment platform for authorized systems. The primary job of the interface is to make evidence, scope, and state legible. The user is a security buyer, engineer, or analyst who needs confidence before acting.

## Direction: "Instrument panel"

Not a marketing site with a product demo attached. The UI should feel like a precise instrument: calibrated, quiet, and legible under pressure. The memorable element is the scan form as a controlled input panel — not a decorative hero, oversized headline, or animated graphic.

## Palette

- Paper `#f4f6f8`
- Panel `#ffffff`
- Ink `#16212c`
- Muted `#5d6b7a`
- Rule `#ccd5df`
- Signal `#1e5a73`

Use severity colors only for findings/status. No warm clay, acid green, purple gradients, cream backgrounds, or neon accents.

## Type

- Headings/UI: `IBM Plex Sans` — engineered, institutional, more characterful than Roboto/Inter.
- Data/code/evidence: `IBM Plex Mono` — used only for CVE IDs, check IDs, timings, and hashes.
- Body: `IBM Plex Sans`.
- Scale: restrained 12/13/14/16/20/28px. No oversized display type except the homepage H1.

## Layout

Public shell:

```
[logo]   Scanner  Intelligence  CLI  Pricing  Docs      [theme icon] [Sign in]

              Vulnerability assessment with evidence
              ┌──────────── controlled scan panel ────────────┐
              │ Target URL                 Scan profile       │
              │ Authorization              [Details] [Start]  │
              └──────────────────────────────────────────────┘
              [scope] [checks] [report]
```

Account console:

```
[sidebar icons+labels] | [page title + one action]
                       | [stat strip]
                       | [primary panel] [secondary panel]
```

Alignment: left-aligned content, one shared grid, right-aligned actions only in headers and form footers.

## Principles

- The scan panel is the hero.
- Information density is acceptable; visual noise is not.
- Iconography is functional: theme, navigation, status, notices.
- Empty states tell the user what to do next.
- Motion is limited to breathing dots and one small page-load reveal.
- Copy is plain, active, and specific.

## Generic-default review

- Rejected cream + serif + clay palette: wrong for a security instrument.
- Rejected near-black + acid accent: too aggressive and already used by the old UI.
- Rejected identical rounded cards everywhere: account tables and evidence lists need different treatment.
- Rejected ALL-CAPS eyebrows above every section: keep only meaningful meta labels.
- Rejected 01/02/03 markers except where the content is genuinely sequential (scan flow).
- Rejected arrow glyphs appended to every link.

## Build constraints

- Preserve React/Tailwind architecture and all behavior.
- Production build must be explicit: `npm run build -- --mode production`.
- Deploy only with absolute source path: `fly deploy /home/astra/Desktop/vulncult --config ... --app vulncult`.
- Verify with browser screenshots and console logs.
