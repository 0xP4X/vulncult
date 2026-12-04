"""VulnCult PDF assessment report.

A document a security lead can hand to management, a client or an auditor:

1. Cover: target, grade, severity counts, and the ledger proof (with QR code).
2. Executive summary in plain language, with what to fix first.
3. One card per finding: what was found, how to fix it, key evidence.
4. Every passed or informational check in a compact table.
5. Scope, method, limitations and how to verify the report.

Palette and type follow the product (IBM Plex, slate blue). The posture score
and grade come from scanner.posture, the same model the web report uses.

    render_report_pdf(report, ledger=None, prepared_for="") -> bytes
"""
from __future__ import annotations

import base64
import html
import io
import math
from datetime import datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from django.conf import settings

SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]


def _cve_severity_label(severity: object) -> str:
    """A CVE's severity for display; CVEs without a CVSS score yet read as such."""
    value = str(severity or "").strip().lower()
    return "Not scored yet" if value in ("", "unknown") else value.capitalize()
SEVERITY_COLOR = {
    "critical": "#b23b34",
    "high": "#c2652a",
    "medium": "#a07a22",
    "low": "#3d7a58",
    "info": "#6b7a89",
}
STATUS_LABEL = {
    "fail": "Failed",
    "confirmed": "Confirmed",
    "warn": "Warning",
    "pass": "Passed",
    "info": "Info",
    "unknown": "Not assessed",
}
PROFILE_LABEL = {
    "full": "Full assessment",
    "free": "Free check",
    "web": "Web application",
    "transport": "Transport security",
    "exposure": "Exposure",
    "email": "Email",
    "edge": "Edge",
    "infrastructure": "Infrastructure",
    "php": "PHP runtime",
}
ACTIONABLE = {"fail", "warn", "confirmed"}

LOGO_SVG = (
    '<svg viewBox="0 0 256 256" width="{size}" height="{size}"><g transform="translate(128 128)">'
    '<path d="M-92-70 H82 L22 42 L-2 82 L-36 18" fill="none" stroke="{color}" stroke-width="24" '
    'stroke-linecap="square" stroke-linejoin="miter"/></g></svg>'
)


def n(count: int, word: str, plural: str | None = None) -> str:
    """'1 check', '3 checks'."""
    return f"{count} {word if count == 1 else (plural or word + 's')}"


def e(value: Any) -> str:
    return html.escape("" if value is None else str(value))


# ---------------------------------------------------------------------------
# Data helpers
# ---------------------------------------------------------------------------

def _when(value: Any) -> str:
    text = str(value or "")
    try:
        moment = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return text
    return moment.strftime("%d %B %Y, %H:%M UTC")


def _host(report: dict[str, Any]) -> str:
    target = report.get("target")
    if isinstance(target, dict):
        target = target.get("url")
    target = str(target or "")
    return urlsplit(target).hostname or target


def _evidence_rows(evidence: Any, limit: int = 8) -> list[tuple[str, str]]:
    """Flatten evidence into a few readable label/value rows."""
    if not isinstance(evidence, dict):
        return []
    rows: list[tuple[str, str]] = []
    for key, value in evidence.items():
        if value in (None, "", [], {}):
            continue
        label = str(key).replace("_", " ").capitalize()
        if isinstance(value, dict):
            parts = [f"{k}: {v}" for k, v in list(value.items())[:6] if v not in (None, "", [], {})]
            text = "; ".join(str(p) for p in parts)
        elif isinstance(value, list):
            items = []
            for item in value[:8]:
                if isinstance(item, dict):
                    items.append(", ".join(f"{k} {v}" for k, v in list(item.items())[:3]))
                else:
                    items.append(str(item))
            text = "; ".join(items) + (f" (+{len(value) - 8} more)" if len(value) > 8 else "")
        else:
            text = str(value)
        if len(text) > 220:
            text = text[:217] + "…"
        rows.append((label, text))
        if len(rows) >= limit:
            break
    return rows


def _qr_data_uri(text: str) -> str:
    try:
        import qrcode
    except ImportError:
        return ""
    qr = qrcode.QRCode(border=0, box_size=6, error_correction=qrcode.constants.ERROR_CORRECT_M)
    qr.add_data(text)
    qr.make(fit=True)
    image = qr.make_image(fill_color="#1c2430", back_color="white")
    buffer = io.BytesIO()
    image.save(buffer, format="PNG")
    return "data:image/png;base64," + base64.b64encode(buffer.getvalue()).decode("ascii")


def _font_faces() -> str:
    fonts = Path(settings.BASE_DIR) / "static" / "admin" / "fonts"
    faces = []
    for weight, name in ((400, "sans-latin-400"), (500, "sans-latin-500"), (600, "sans-latin-600")):
        path = fonts / f"ibm-plex-{name}-normal.woff2"
        if path.exists():
            faces.append(f"@font-face {{ font-family: 'Plex'; font-weight: {weight}; src: url('{path.as_uri()}'); }}")
    mono = fonts / "ibm-plex-mono-latin-400-normal.woff2"
    if mono.exists():
        faces.append(f"@font-face {{ font-family: 'PlexMono'; src: url('{mono.as_uri()}'); }}")
    return "\n".join(faces)


# ---------------------------------------------------------------------------
# Graphics
# ---------------------------------------------------------------------------

def _dial(score: int | None, grade: str | None) -> str:
    if score is None:
        return """
<svg viewBox="0 0 130 130" width="34mm" height="34mm">
  <circle cx="65" cy="65" r="52" fill="none" stroke="#e6ebf0" stroke-width="10" stroke-dasharray="6 6"/>
  <text x="65" y="66" text-anchor="middle" font-family="Plex" font-weight="600" font-size="30" fill="#8a95a3">–</text>
  <text x="65" y="88" text-anchor="middle" font-family="Plex" font-size="11" fill="#5b6675">No grade</text>
</svg>"""
    r = 52
    c = 2 * math.pi * r
    color = "#2f7a55" if score >= 80 else "#a07a22" if score >= 60 else "#c2652a" if score >= 40 else "#b23b34"
    return f"""
<svg viewBox="0 0 130 130" width="34mm" height="34mm">
  <circle cx="65" cy="65" r="{r}" fill="none" stroke="#e6ebf0" stroke-width="10"/>
  <circle cx="65" cy="65" r="{r}" fill="none" stroke="{color}" stroke-width="10" stroke-linecap="round"
          stroke-dasharray="{c * score / 100:.2f} {c:.2f}" transform="rotate(-90 65 65)"/>
  <text x="65" y="66" text-anchor="middle" font-family="Plex" font-weight="600" font-size="34" fill="#1c2430">{score}</text>
  <text x="65" y="88" text-anchor="middle" font-family="Plex" font-size="12" fill="#5b6675">Grade {grade}</text>
</svg>"""


def _severity_bars(counts: dict[str, int]) -> str:
    top = max([counts.get(s, 0) for s in SEVERITY_ORDER[:4]] + [1])
    rows = []
    for i, sev in enumerate(SEVERITY_ORDER[:4]):
        n = counts.get(sev, 0)
        width = 0 if not n else max(2, 118 * n / top)
        y = i * 15
        rows.append(
            f'<text x="0" y="{y + 9}" font-family="Plex" font-size="8" fill="#5b6675">{sev.capitalize()}</text>'
            f'<rect x="38" y="{y + 2}" width="118" height="8" rx="2" fill="#eef2f5"/>'
            f'<rect x="38" y="{y + 2}" width="{width:.1f}" height="8" rx="2" fill="{SEVERITY_COLOR[sev]}"/>'
            f'<text x="162" y="{y + 9}" font-family="Plex" font-weight="600" font-size="8" fill="#1c2430">{n}</text>'
        )
    return f'<svg viewBox="0 0 175 60" width="78mm" height="27mm">{"".join(rows)}</svg>'


# ---------------------------------------------------------------------------
# Document
# ---------------------------------------------------------------------------

def render_report_pdf(report: dict[str, Any], *, ledger: dict[str, Any] | None = None, prepared_for: str = "") -> bytes:
    from weasyprint import HTML

    return HTML(string=build_report_html(report, ledger=ledger, prepared_for=prepared_for)).write_pdf()


def build_report_html(report: dict[str, Any], *, ledger: dict[str, Any] | None = None, prepared_for: str = "") -> str:
    summary = report.get("summary") or {}
    checks = [c for c in report.get("checks") or [] if isinstance(c, dict)]
    findings = [c for c in checks if c.get("status") in ACTIONABLE]
    findings.sort(
        key=lambda c: (
            SEVERITY_ORDER.index(c.get("severity")) if c.get("severity") in SEVERITY_ORDER else 9,
            -(c.get("impact_score") or 0),
        )
    )
    open_findings = [f for f in findings if not isinstance(f.get("_exception"), dict)]
    accepted = [f for f in findings if isinstance(f.get("_exception"), dict)]
    others = [c for c in checks if c.get("status") not in ACTIONABLE]
    counts = {s: 0 for s in SEVERITY_ORDER}
    for f in open_findings:
        counts[str(f.get("severity") or "info")] = counts.get(str(f.get("severity") or "info"), 0) + 1
    from scanner.posture import assess, classify

    posture = assess(checks)
    score = posture["score"]
    grade = posture["grade"]
    host = _host(report)
    profile = PROFILE_LABEL.get(str(report.get("profile")), str(report.get("profile") or "Assessment"))
    modules = report.get("modules") or []
    scanned = _when(report.get("created_at"))
    report_id = str(report.get("id") or "")
    authorization = report.get("authorization") or {}
    passed = sum(1 for c in checks if c.get("status") == "pass")
    not_assessed = sum(1 for c in checks if c.get("status") == "unknown")

    # ---- Executive summary text ------------------------------------------------
    need = len(open_findings)
    exposures = [f for f in open_findings if classify(f)[0] == "exposure"]
    hardening = [f for f in open_findings if classify(f)[0] == "hardening"]
    areas = posture["hardening"]["areas"]
    verdict = f"{posture['headline']}." if posture["complete"] else "This assessment is incomplete, so it has no grade."
    if not posture["complete"]:
        exec_text = (
            f"VulnCult ran {n(len(checks), 'check')} against {host} on {scanned}. {posture['incomplete_reason']} "
            "The results below describe only what could be observed; they are not a verdict on the site's security."
        )
    else:
        exec_text = (
            f"VulnCult ran {n(len(checks), 'check')} across {n(len(modules), 'module') if modules else 'the selected modules'} against {host} on {scanned}. "
            + (
                f"{len(exposures)} result{'s' if len(exposures) != 1 else ''} could give an attacker a way in "
                f"({posture['exposures']['proven']} proven). "
                if exposures
                else "Nothing found gives an attacker a way in. "
            )
            + (
                f"{len(hardening)} hardening gap{'s' if len(hardening) != 1 else ''} in {len(areas)} area{'s' if len(areas) != 1 else ''} "
                f"({', '.join(a['label'].lower() for a in areas)}) "
                + ("would strengthen defences but is not a weakness on its own. " if len(hardening) == 1 else "would strengthen defences but are not weaknesses on their own. ")
                if hardening
                else ""
            )
            + f"{n(passed, 'check')} passed"
            + (f", {not_assessed} could not be assessed from outside" if not_assessed else "")
            + (f", and {len(accepted)} {'are' if len(accepted) != 1 else 'is'} accepted as a known risk" if accepted else "")
            + "."
        )

    fix_first = (exposures + hardening)[:5]
    fix_rows = "".join(
        f"""<tr><td><span class="pill pill-{e(f.get('severity'))}">{e(str(f.get('severity') or 'info').capitalize())}</span></td>
        <td><strong>{e(f.get('title'))}</strong><br><span class="muted">{e(f.get('recommendation') or f.get('summary'))}</span></td></tr>"""
        for f in fix_first
    )

    # ---- Possible known vulnerabilities (version matches, not proven) ---------------
    vuln_checks = [c for c in checks if str(c.get("id") or "").startswith("vuln_") and isinstance(c.get("evidence"), dict)]
    vulns_html = ""
    if vuln_checks:
        totals = ((summary.get("posture") or {}).get("possible_vulns") or {}) if isinstance(summary, dict) else {}
        blocks = []
        for c in vuln_checks:
            ev = c["evidence"]
            confidence = str(ev.get("confidence") or "")
            cat = ev.get("catalogue") if isinstance(ev.get("catalogue"), dict) else {}
            rows = "".join(
                f"""<tr><td class="mono">{e(cv.get('cve_id'))}</td>
                <td><span class="pill pill-{e(cv.get('severity') if cv.get('severity') in SEVERITY_ORDER else 'info')}">{e(_cve_severity_label(cv.get('severity')))}{(' ' + e(cv.get('cvss'))) if cv.get('cvss') is not None else ''}</span></td>
                <td>{'<span class="pill pill-critical">KEV</span>' if cv.get('kev') else ''}</td>
                <td>{e(f"{float(cv['epss']) * 100:.1f}%") if isinstance(cv.get('epss'), (int, float)) else ''}</td>
                <td>{e(cv.get('fixed_version') or '')}</td>
                <td>{e(cv.get('title'))}</td></tr>"""
                for cv in ev.get("cves") or [] if isinstance(cv, dict)
            )
            more = int(ev.get("more") or 0)
            blocks.append(f"""
<div class="vuln">
  <h3>{e(ev.get('product_name') or ev.get('product'))} <span class="mono">{e(ev.get('version'))}</span></h3>
  <p class="muted">Detected from {e(ev.get('source') or 'the scanned responses')}, {e('uncertain version' if confidence == 'low' else (confidence + ' confidence') if confidence else 'unknown confidence')}
  {f"· {int(ev.get('kev_count') or 0)} matched CVE(s) on the Known Exploited Vulnerabilities (KEV) list" if ev.get('kev_count') else ''}
  {f"· upgrade to {e(ev.get('recommended_version'))} or later" if ev.get('recommended_version') else ''}</p>
  {'<p class="muted">The version is uncertain: distributions may backport fixes without changing the version number. Confirm the running version before acting.</p>' if confidence == 'low' else ''}
  <table class="checks"><thead><tr><th>CVE</th><th>Severity</th><th>KEV</th><th>EPSS</th><th>Fixed in</th><th>Title</th></tr></thead><tbody>{rows}</tbody></table>
  <p class="muted small">{f"{more} more matched CVE(s) not listed. " if more else ''}Catalogue synced {e(_when(cat.get('synced_at')) if cat.get('synced_at') else 'never')}.{' The catalogue is out of date; recent CVEs may be missing.' if cat.get('stale') else ''}</p>
</div>""")
        intro = (
            f"{n(int(totals.get('cves') or 0), 'CVE')} across {n(int(totals.get('products') or 0), 'product')}; "
            f"{int(totals.get('kev') or 0)} of the listed CVEs are on the KEV list. " if totals else ""
        )
        vulns_html = (
            '<h2 style="margin-top:10mm">Possible known vulnerabilities</h2>'
            f'<p class="lede">{intro}Matched from the software versions the scan detected: version-based, not proven on the target. '
            "EPSS is the FIRST Exploit Prediction Scoring System probability of exploitation in the next 30 days.</p>"
            + "".join(blocks)
        )

    # ---- Finding cards -------------------------------------------------------------
    def card(f: dict[str, Any], index: int) -> str:
        sev = str(f.get("severity") or "info")
        rows = _evidence_rows(f.get("evidence"))
        evidence = (
            "<table class='evidence'>"
            + "".join(f"<tr><th>{e(k)}</th><td>{e(v)}</td></tr>" for k, v in rows)
            + "</table>"
            if rows
            else ""
        )
        exception = f.get("_exception") if isinstance(f.get("_exception"), dict) else None
        return f"""
<article class="finding" style="border-left-color:{SEVERITY_COLOR.get(sev, '#6b7a89')}">
  <div class="finding-meta">
    <span class="pill pill-{e(sev)}">{e(sev.capitalize())}</span>
    <span>{e(STATUS_LABEL.get(str(f.get('status')), f.get('status')))}</span>
    <span class="muted">{e(f.get('module_name') or f.get('module'))}</span>
    <span class="finding-no">F-{index:02d}</span>
  </div>
  <h3>{e(f.get('title'))}</h3>
  <p class="label">What we found</p>
  <p>{e(f.get('summary'))}</p>
  {f'<p class="label">How to fix it</p><p>{e(f.get("recommendation"))}</p>' if f.get('recommendation') else ''}
  {f'<p class="label">Accepted risk</p><p>{e(exception.get("reason") or "Marked as an accepted exception.")}</p>' if exception else ''}
  {f'<p class="label">Evidence</p>{evidence}' if evidence else ''}
</article>"""

    findings_html = "".join(card(f, i + 1) for i, f in enumerate(exposures)) or (
        "<p class='empty'>No exposures found: nothing observed gives an attacker a way in.</p>"
    )
    hardening_html = ""
    number = len(exposures)
    for area in areas:
        members = [f for f in hardening if classify(f)[1] == area["family"]]
        if not members:
            continue
        hardening_html += f"<h3 class='area'>{e(area['label'])}</h3>"
        for f in members:
            number += 1
            hardening_html += card(f, number)
    accepted_html = "".join(card(f, number + i + 1) for i, f in enumerate(accepted))
    others.sort(key=lambda c: (0 if c.get("status") == "pass" else 1, str(c.get("module_name") or ""), str(c.get("title") or "")))
    other_rows = "".join(
        f"<tr><td>{e(c.get('title'))}</td><td class='muted'>{e(c.get('module_name') or c.get('module'))}</td>"
        f"<td><span class='status status-{e(c.get('status'))}'>{e(STATUS_LABEL.get(str(c.get('status')), c.get('status')))}</span></td></tr>"
        for c in others
    )

    # ---- Ledger proof --------------------------------------------------------------
    ledger_cover = ""
    ledger_appendix = "<p>This report has not been recorded in the VulnCult security ledger.</p>"
    if ledger:
        url = ledger.get("verify_url") or ""
        qr = _qr_data_uri(url) if url else ""
        ledger_cover = f"""
<div class="proof">
  {f'<img src="{qr}" class="qr" alt="">' if qr else ''}
  <div>
    <p class="proof-title">Signed in the VulnCult security ledger</p>
    <p>Entry #{e(ledger.get('seq'))}, recorded {e(_when(ledger.get('recorded_at')))}.
    {'Scan the code or open the link to confirm this report is genuine and unchanged.' if url else 'Share the proof from the report page to get a public verification link.'}</p>
    {f'<p class="mono small">{e(url)}</p>' if url else ''}
  </div>
</div>"""
        ledger_appendix = f"""
<p>The results in this report are recorded as entry #{e(ledger.get('seq'))} of the VulnCult security ledger, a signed,
append-only chain. Altering or back-dating the result would break the chain and the signature.</p>
<table class="kv">
  <tr><th>Entry fingerprint (SHA-256)</th><td class="mono small">{e(ledger.get('entry_hash'))}</td></tr>
  <tr><th>Signing key</th><td class="mono small">{e(ledger.get('key_id'))} (Ed25519)</td></tr>
  <tr><th>Recorded</th><td>{e(_when(ledger.get('recorded_at')))}</td></tr>
  {f"<tr><th>Verify online</th><td class='mono small'>{e(url)}</td></tr>" if url else ''}
</table>
<p class="muted">Verification checks the signature against VulnCult's published public key and can be done offline;
see “Verify a proof of assessment” in the VulnCult documentation.</p>"""

    active = {"web_vulns", "active_exploits", "sqli_basic", "rce_basic", "xss_reflected", "path_traversal", "ssrf_basic"}
    active_note = (
        "<li>This assessment also sent harmless test inputs (for example a single quote or a read-only "
        "<span class='mono'>id</span> command) to detect injection flaws. They do not change data, create accounts or keep access.</li>"
        if active & {str(m) for m in modules}
        else "<li>No test inputs were sent: these checks only read what the target returns, and nothing on the target was changed.</li>"
    )
    auth_ref = str(authorization.get("reference") or "")
    auth_text = (
        f"Authorization reference {e(auth_ref)}"
        if auth_ref and not auth_ref.startswith("attestation-")
        else "The requester attested they own the target or have written permission to assess it"
        + (f" ({e(_when(authorization.get('attested_at')))})" if authorization.get("attested_at") else "")
    )

    css = f"""
{_font_faces()}
@page {{
  size: A4; margin: 20mm 17mm 18mm 17mm;
  @top-left {{ content: "VulnCult · {e(host)}"; font-family: Plex; font-size: 7.5pt; color: #5b6675; }}
  @top-right {{ content: "Confidential"; font-family: Plex; font-size: 7.5pt; color: #5b6675; }}
  @bottom-left {{ content: "Report {e(report_id)}"; font-family: PlexMono; font-size: 7pt; color: #8a95a3; }}
  @bottom-right {{ content: "Page " counter(page) " of " counter(pages); font-family: Plex; font-size: 7.5pt; color: #5b6675; }}
}}
@page cover {{ margin: 0; @top-left {{ content: none; }} @top-right {{ content: none; }} @bottom-left {{ content: none; }} @bottom-right {{ content: none; }} }}
* {{ box-sizing: border-box; }}
body {{ font-family: Plex, "Helvetica Neue", Arial, sans-serif; color: #1c2430; font-size: 9.5pt; line-height: 1.5; margin: 0; }}
.mono {{ font-family: PlexMono, monospace; }}
.small {{ font-size: 7.5pt; word-break: break-all; }}
.muted {{ color: #5b6675; }}
h2 {{ font-size: 15pt; font-weight: 600; margin: 0 0 1mm; letter-spacing: -0.01em; }}
h2 + .lede {{ color: #5b6675; margin: 0 0 6mm; }}
h3 {{ font-size: 11pt; font-weight: 600; margin: 1.5mm 0 2mm; }}
section {{ page-break-before: always; }}
.eyebrow {{ font-size: 7.5pt; font-weight: 600; letter-spacing: .14em; text-transform: uppercase; color: #35586f; margin: 0 0 2mm; }}

/* Cover */
.cover {{ page: cover; height: 297mm; position: relative; }}
.cover-band {{ background: #16202c; color: #fff; padding: 22mm 20mm 16mm; }}
.brand {{ display: flex; align-items: center; gap: 3mm; font-weight: 600; font-size: 13pt; }}
.cover-title {{ font-size: 9pt; letter-spacing: .16em; text-transform: uppercase; color: #9bb8c8; margin: 18mm 0 3mm; }}
.cover-host {{ font-family: PlexMono, monospace; font-size: 26pt; line-height: 1.15; margin: 0; word-break: break-all; }}
.cover-sub {{ color: #cbd5e1; margin-top: 3mm; font-size: 10pt; }}
.cover-body {{ padding: 14mm 20mm 0; }}
.cover-grid {{ display: flex; gap: 10mm; align-items: center; }}
.cover-verdict p {{ margin: 0 0 1.5mm; }}
.verdict {{ font-size: 14pt; font-weight: 600; line-height: 1.3; }}
.facts {{ width: 100%; border-collapse: collapse; margin-top: 10mm; }}
.facts th {{ text-align: left; font-weight: 500; color: #5b6675; font-size: 8pt; padding: 2.2mm 0; width: 38mm; border-bottom: 1px solid #e6ebf0; }}
.facts td {{ padding: 2.2mm 0; border-bottom: 1px solid #e6ebf0; }}
.counts {{ display: flex; gap: 3mm; margin-top: 8mm; }}
.count {{ flex: 1; border: 1px solid #d8dee7; border-radius: 2mm; padding: 3mm; border-top: 1.2mm solid var(--c); }}
.count b {{ display: block; font-size: 16pt; font-weight: 600; }}
.count span {{ font-size: 7.5pt; color: #5b6675; text-transform: capitalize; }}
.proof {{ display: flex; gap: 5mm; align-items: center; margin-top: 10mm; padding: 4mm 5mm; border: 1px solid #c8e3d4; background: #f1f8f4; border-radius: 2mm; }}
.proof p {{ margin: 0 0 1mm; }}
.proof-title {{ font-weight: 600; color: #26654a; }}
.qr {{ width: 24mm; height: 24mm; }}
.cover-foot {{ position: absolute; bottom: 14mm; left: 20mm; right: 20mm; font-size: 7.5pt; color: #8a95a3; border-top: 1px solid #e6ebf0; padding-top: 3mm; }}

/* Summary */
.exec {{ font-size: 10.5pt; line-height: 1.6; margin: 0 0 6mm; }}
.two {{ display: flex; gap: 8mm; }}
.panel {{ border: 1px solid #d8dee7; border-radius: 2mm; padding: 4mm 5mm; flex: 1; }}
.panel h4 {{ margin: 0 0 2mm; font-size: 8.5pt; font-weight: 600; color: #5b6675; text-transform: uppercase; letter-spacing: .08em; }}
.stat-list {{ width: 100%; border-collapse: collapse; }}
.stat-list td {{ padding: 1.2mm 0; }}
.stat-list td:last-child {{ text-align: right; font-weight: 600; }}
table.fix {{ width: 100%; border-collapse: collapse; margin-top: 3mm; }}
table.fix td {{ vertical-align: top; padding: 2.6mm 2mm 2.6mm 0; border-bottom: 1px solid #e6ebf0; }}
table.fix td:first-child {{ width: 20mm; }}

.pill {{ display: inline-block; padding: .4mm 2mm; border-radius: 1mm; font-size: 7pt; font-weight: 600; color: #fff; }}
.pill-critical {{ background: #b23b34; }} .pill-high {{ background: #c2652a; }} .pill-medium {{ background: #a07a22; }}
.pill-low {{ background: #3d7a58; }} .pill-info {{ background: #6b7a89; }}

/* Findings */
.finding {{ border: 1px solid #d8dee7; border-left: 1.4mm solid #6b7a89; border-radius: 1.5mm; padding: 4mm 5mm; margin: 0 0 4mm; page-break-inside: avoid; }}
.finding-meta {{ display: flex; gap: 3mm; align-items: center; font-size: 8pt; }}
.finding-no {{ margin-left: auto; color: #8a95a3; font-family: PlexMono, monospace; }}
.label {{ font-size: 7.5pt; font-weight: 600; letter-spacing: .08em; text-transform: uppercase; color: #5b6675; margin: 2.5mm 0 .5mm; }}
.finding p {{ margin: 0; }}
table.evidence {{ width: 100%; border-collapse: collapse; margin-top: 1mm; background: #f6f8fa; border-radius: 1mm; }}
table.evidence th {{ text-align: left; font-weight: 500; color: #5b6675; font-size: 7.5pt; width: 32mm; padding: 1.3mm 2mm; vertical-align: top; }}
table.evidence td {{ font-family: PlexMono, monospace; font-size: 7.3pt; padding: 1.3mm 2mm; word-break: break-word; }}
.area {{ font-size: 10pt; color: #35586f; margin: 5mm 0 2mm; }}
.vuln {{ margin: 0 0 5mm; page-break-inside: avoid; }}
.vuln p {{ margin: 0 0 1.5mm; }}
.empty {{ padding: 8mm; text-align: center; color: #5b6675; border: 1px dashed #d8dee7; border-radius: 2mm; }}

/* Checks table */
table.checks {{ width: 100%; border-collapse: collapse; font-size: 8.5pt; }}
table.checks th {{ text-align: left; font-size: 7.5pt; color: #5b6675; font-weight: 500; border-bottom: 1px solid #d8dee7; padding: 1.5mm 2mm 1.5mm 0; }}
table.checks td {{ padding: 1.6mm 2mm 1.6mm 0; border-bottom: 1px solid #eef1f4; }}
table.checks tr {{ page-break-inside: avoid; }}
.status {{ font-size: 7.5pt; font-weight: 600; }}
.status-pass {{ color: #2f7a55; }} .status-info {{ color: #5b6675; }} .status-unknown {{ color: #a07a22; }}

table.kv {{ width: 100%; border-collapse: collapse; margin: 3mm 0; }}
table.kv th {{ text-align: left; width: 48mm; font-weight: 500; color: #5b6675; padding: 1.8mm 0; border-bottom: 1px solid #eef1f4; vertical-align: top; }}
table.kv td {{ padding: 1.8mm 0; border-bottom: 1px solid #eef1f4; }}
ul.plain {{ margin: 1mm 0 4mm; padding-left: 4mm; }}
ul.plain li {{ margin-bottom: 1.2mm; }}
"""

    return f"""<!doctype html><html><head><meta charset="utf-8"><title>VulnCult assessment · {e(host)}</title><style>{css}</style></head><body>

<div class="cover">
  <div class="cover-band">
    <div class="brand">{LOGO_SVG.format(size=26, color='#9bb8c8')}<span>VulnCult</span></div>
    <p class="cover-title">Security assessment report</p>
    <p class="cover-host">{e(host)}</p>
    <p class="cover-sub">{e(profile)} · {e(scanned)}</p>
  </div>
  <div class="cover-body">
    <div class="cover-grid">
      {_dial(score, grade)}
      <div class="cover-verdict">
        <p class="eyebrow">Posture: {e(posture['label'])}</p>
        <p class="verdict">{e(verdict)}</p>
        <p class="muted">{n(len(checks), 'check')} · {passed} passed · {n(len(exposures), 'exposure')} · {n(len(hardening), 'hardening gap')}</p>
      </div>
    </div>
    <div class="counts">
      {''.join(f'<div class="count" style="--c:{SEVERITY_COLOR[s]}"><b>{posture["exposures"]["by_severity"][s]}</b><span>{s} exposure{"s" if posture["exposures"]["by_severity"][s] != 1 else ""}</span></div>' for s in SEVERITY_ORDER[:4])}
      <div class="count" style="--c:#35586f"><b>{posture["hardening"]["count"]}</b><span>hardening gap{"s" if posture["hardening"]["count"] != 1 else ""}</span></div>
    </div>
    <table class="facts">
      {f'<tr><th>Prepared for</th><td>{e(prepared_for)}</td></tr>' if prepared_for else ''}
      <tr><th>Target</th><td class="mono">{e(report.get('target') if isinstance(report.get('target'), str) else host)}</td></tr>
      <tr><th>Assessment</th><td>{e(profile)}, {n(len(modules), 'module')}</td></tr>
      <tr><th>Scanned</th><td>{e(scanned)}</td></tr>
      <tr><th>Report ID</th><td class="mono">{e(report_id)}</td></tr>
    </table>
    {ledger_cover}
  </div>
  <div class="cover-foot">Confidential. Prepared by VulnCult for the organization that owns or is authorized to assess this target.
  Results describe what was observable from the internet at the time of the scan.</div>
</div>

<section>
  <p class="eyebrow">Executive summary</p>
  <h2>{e(verdict)}</h2>
  <p class="lede">{f"Grade {grade} · posture score {score} of 100 ({e(posture['label']).lower()})" if posture['complete'] else "No grade: " + e(posture['incomplete_reason'])}</p>
  <p class="exec">{e(exec_text)}</p>
  <div class="two">
    <div class="panel"><h4>Exposures by severity</h4>{_severity_bars(posture["exposures"]["by_severity"])}</div>
    <div class="panel"><h4>Results</h4>
      <table class="stat-list">
        <tr><td>Checks run</td><td>{len(checks)}</td></tr>
        <tr><td>Exposures</td><td>{len(exposures)}</td></tr>
        <tr><td>Hardening gaps</td><td>{len(hardening)}</td></tr>
        <tr><td>Passed</td><td>{passed}</td></tr>
        <tr><td>Informational or not assessable</td><td>{len(others) - passed}</td></tr>
        {f'<tr><td>Accepted risks</td><td>{len(accepted)}</td></tr>' if accepted else ''}
      </table>
    </div>
  </div>
  {('<h3 style="margin-top:8mm">Fix these first</h3><table class="fix">' + fix_rows + '</table>') if fix_rows else ''}
</section>

<section>
  <p class="eyebrow">Findings</p>
  <h2>Exposures</h2>
  <p class="lede">Results that could give an attacker a way in. These determine the grade.</p>
  {findings_html}
  {vulns_html}
  {('<h2 style="margin-top:10mm">Hardening improvements</h2><p class="lede">Defence-in-depth gaps, grouped by cause. Worth fixing, but not weaknesses on their own: together they can lower the score by at most ' + str(int(posture['hardening']['cap'])) + ' points.</p>' + hardening_html) if hardening_html else ''}
  {('<h3 style="margin-top:8mm">Accepted risks</h3><p class="muted">Findings the organization reviewed and accepted. They are excluded from the score.</p>' + accepted_html) if accepted_html else ''}
</section>

<section>
  <p class="eyebrow">All other checks</p>
  <h2>Passed and informational checks</h2>
  <p class="lede">{passed} passed. Informational results record what was observed without indicating a problem; “not assessed” means the check could not run from outside.</p>
  <table class="checks"><thead><tr><th>Check</th><th>Module</th><th>Result</th></tr></thead><tbody>{other_rows}</tbody></table>
</section>

<section>
  <p class="eyebrow">Scope, method and proof</p>
  <h2>How this assessment was done</h2>
  <table class="kv">
    <tr><th>Target</th><td class="mono">{e(report.get('target') if isinstance(report.get('target'), str) else host)}</td></tr>
    <tr><th>Assessment</th><td>{e(profile)}: {n(len(modules), 'module')}, {n(len(checks), 'check')}</td></tr>
    <tr><th>Started / finished</th><td>{e(_when(report.get('created_at')))} / {e(_when(report.get('finished_at')))}</td></tr>
    <tr><th>Authorization</th><td>{auth_text}</td></tr>
    <tr><th>Report schema</th><td>{e(report.get('schema_version') or report.get('report_version') or '')}</td></tr>
  </table>
  <h3>Method</h3>
  <ul class="plain">
    <li>Checks run from the internet against the target, as an outside visitor or attacker would see it.</li>
    <li>They observe responses, headers, TLS certificates, DNS records and publicly reachable files.</li>
    {active_note}
    <li>Every finding is backed by recorded evidence. Checks that look for files or endpoints compare each answer with how the site responds to a page that cannot exist, so catch-all pages and firewall challenges are not reported as findings.</li>
  </ul>
  <h3>Limitations</h3>
  <ul class="plain">
    <li>This is not authenticated testing or a manual penetration test. Issues behind sign-in, in source code or in internal systems are out of scope.</li>
    <li>Results describe the moment of the scan. Changes since then are not reflected.</li>
  </ul>
  <h3>How the grade works</h3>
  <ul class="plain">
    <li>The grade reflects exposures: results that could give an attacker a way in, weighted by severity and by how firmly they were proven.</li>
    <li>Hardening gaps (headers, banners, protocol versions, email policy) are grouped by cause and can lower the score by at most {int(posture['hardening']['cap'])} points, so they alone never produce a C, D or F.</li>
    <li>A proven critical exposure means F; a proven high exposure means at most D. If the site blocked the checks or only forwards elsewhere, there is no grade.</li>
  </ul>
  <h3>Severity</h3>
  <table class="kv">
    <tr><th><span class="pill pill-critical">Critical</span></th><td>Direct, likely compromise. Fix immediately.</td></tr>
    <tr><th><span class="pill pill-high">High</span></th><td>Serious weakness an attacker can use. Fix within days.</td></tr>
    <tr><th><span class="pill pill-medium">Medium</span></th><td>Weakens defences or enables other attacks. Plan a fix.</td></tr>
    <tr><th><span class="pill pill-low">Low</span></th><td>Hardening improvement.</td></tr>
  </table>
  <h3>Proof of record</h3>
  {ledger_appendix}
</section>
</body></html>"""
