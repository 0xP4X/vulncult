# VulnCult project review: YouTube video brief

Status: draft for production. Every factual line cites the repo doc it comes from. If a claim here changes in the product, change the source doc first, then this brief.

## Deliverables

| # | Video | Length | Aspect | Purpose |
|---|---|---|---|---|
| 1 | Project review | 75–90 s | 16:9 | Main upload, description links to vulncult.com |
| 2 | Teaser cut | 15 s | 16:9 and 9:16 | Shorts and the top of the main video's description |

## Audience and promise

Security leads and developers who run web applications and need a fast, evidence-backed view of their external exposure.

Promise, in one line: **Run a bounded assessment, see the evidence behind each result, and get a report with clear fixes.**

Do not promise: "finds every vulnerability", "secures your site", "replaces a penetration test", or any compliance certification. The docs state the opposite (see Claims to avoid).

## Source facts (verified against the repo)

| Claim | Source |
|---|---|
| 43 assessment modules across web policy, transport, exposure, edge, email, runtime, network, active testing, AI-generated-code risks and known vulnerabilities | [docs/02-MODULES.md](../02-MODULES.md), [docs/00-OVERVIEW.md](../00-OVERVIEW.md) |
| Every assessment requires an explicit authorization attestation; targets must resolve inside the approved scope before a request is sent | [docs/00-OVERVIEW.md](../00-OVERVIEW.md) |
| Passive by default; active checks run only in the `active` and `comprehensive` profiles and never change or extract data | [docs/00-OVERVIEW.md](../00-OVERVIEW.md) |
| Each result shows what was observed, confidence, recommended action and limits | [docs/00-OVERVIEW.md](../00-OVERVIEW.md) |
| Reports rank next actions, list coverage gaps and include a SHA-256 evidence manifest; no generative model invents findings | [README.md](../../README.md) |
| Daily CVE intelligence sync from NVD, OSV, CISA KEV and FIRST EPSS; browsable at `/intelligence`; imported metadata is not a confirmed finding | [README.md](../../README.md) |
| Free plan: no account, one limited scan every 24 hours (headers and cookies modules), preview report | [README.md](../../README.md) |
| Business: full reports, PDF/JSON exports, saved reports, 10,000 API requests per month, up to five API keys | [README.md](../../README.md) |
| MCP endpoint for AI clients; the scanner stays the source of truth and raw response evidence is not sent to the model | [README.md](../../README.md) |
| A clean report means checked conditions were not observed; it does not prove a system is free of vulnerabilities | [docs/00-OVERVIEW.md](../00-OVERVIEW.md) |

Only the platform's own facts go in the video. Pricing and plan limits change, so show them only as on-screen text checked against the live pricing page on the day of publishing.

## Claims to avoid (and why)

- "Finds all vulnerabilities" or "100% coverage": the docs say a clean report does not prove absence, and the catalogue is bounded.
- "Automatically fixes" or "AI finds bugs": the scanner is deterministic; AI only summarises verified output.
- "Certified", "compliant with X": the compliance work is planned (PCI DSS, ISO 27001, SOC 2 design not written); say "planned" if mentioned at all.
- Named customers, logos, awards, or country-specific claims: none are sourced in the repo.
- Any on-screen result from a real third-party site without written permission from its owner. Use the project's own test lab or a site you control.

## Storyboard: main video (about 85 s)

Narration is written to be read aloud at a calm pace (about 150 words per minute). Lines in *italics* are on-screen text.

| Time | Visual | Narration |
|---|---|---|
| 0:00–0:07 | Logo on dark background, then the public home page | "Most teams find out about a misconfigured website after someone else does. VulnCult is a bounded assessment platform that shows you what it found, and why." |
| 0:07–0:17 | Target entry form with the authorization checkbox ticked | "Every assessment starts with an authorization attestation. Targets must resolve inside the approved scope before a single request is sent." *Authorization first* |
| 0:17–0:30 | Module catalogue (`/intelligence` or module list) scrolling | "Forty-three modules cover web policy, transport, exposure, email, network and known vulnerabilities. Passive checks run by default." *43 modules · passive by default* |
| 0:30–0:45 | A result card: observed value, confidence, recommended action, limits | "Each result records what was observed, how confident the check is, what to do, and where the check stops." *Evidence on every result* |
| 0:45–0:58 | Report view: ranked next actions, coverage gaps, evidence manifest | "Reports rank the next actions, list what was not checked, and carry a SHA-256 manifest of the evidence." *Ranked actions · coverage gaps* |
| 0:58–1:10 | `/intelligence` page: CVE catalogue, KEV and EPSS badges, sortable | "A daily sync from NVD, OSV, CISA KEV and EPSS keeps a vulnerability catalogue current. Imported metadata is labelled as metadata, not as a confirmed finding." *Metadata is not a confirmed finding* |
| 1:10–1:22 | Terminal or MCP client calling the assessment tool | "The same engine is available to AI clients over MCP. The model reads verified summaries; the scanner stays the source of truth." |
| 1:22–1:30 | Logo, vulncult.com URL, "Read the limits before you rely on a report" | "A clean report means the checked conditions were not observed. It does not prove a system is free of vulnerabilities. Start with an authorised target at vulncult.com." *A clean report is not proof of safety* |

Notes for the cut:

- Keep the limits line in the video. It is the single most important line for credibility.
- Do not show plan prices unless they are checked live that day.

## Storyboard: teaser (15 s)

| Time | Visual | Narration / text |
|---|---|---|
| 0:00–0:04 | A result card with a finding and its evidence | "Found a misconfiguration? See the evidence first." |
| 0:04–0:10 | Ranked next actions in a report | "Then get the ranked fixes." |
| 0:10–0:15 | Logo and URL | "VulnCult. Authorised assessments, with the limits shown." |

## Production rules

1. **Real product footage only.** Use screen recordings of the running app (`docs` and the frontend in `frontend/`). The Creatify Ad Agent generates footage; per its own rules, generated footage must not stand in for a product's real screens or staff. Product UI must come from a real capture (its `screen_replace` or a direct recording), never a generated mock.
2. **No invented results.** Any finding shown must come from an actual run recorded in the app. Blur hostnames and IPs unless the target is one you own.
3. **Captions on everything.** Burn in captions; the narration must match the on-screen text.
4. **Music** is optional and must be royalty-free with a licence file kept in the repo or the video's description.
5. **Disclosure line** in the description: "Demo of an authorised test target. Results shown are from the project's own lab." (edit to match the real target used).

## Description (paste into YouTube)

VulnCult is a bounded vulnerability assessment platform for web applications and infrastructure. It runs a catalogue of checks, records the evidence behind each result, and produces a report with remediation guidance.

Only assess systems you own or have written permission to test.

Links: vulncult.com · Responsible use: docs/05-RESPONSIBLE-USE.md

Chapters: 0:00 Intro · 0:07 Authorization · 0:17 Modules · 0:30 Evidence · 0:45 Reports · 0:58 Catalogue · 1:10 MCP · 1:22 Limits

## Creatify brief (for a new Creatify session, after sign-in)

The Creatify Ad Agent plugin is installed at user scope, but its `composer_*` tools need Creatify OAuth sign-in and a **new conversation** to load. Paste this into that new conversation:

> Make a 16:9 explainer, 85 seconds, for YouTube, of the VulnCult project review. Follow `docs/marketing/youtube-project-review-brief.md` in the repo: use its storyboard and claims exactly, keep the limits line, and do not add claims that are not in the brief. Use real screen captures of the app for all product UI; do not generate product screens. Use the cited facts only. Then produce the 15-second teaser from the same footage in 16:9 and 9:16.

## Open decisions for the user

1. Which real target (lab or owned site) to show in the demo results.
2. Whether to publish the Free-plan or Business details in the video (default: no prices).
3. Voiceover: the narration in this brief is the text; a human voice reads better for a project review than a synthetic voice. Decide before production.
