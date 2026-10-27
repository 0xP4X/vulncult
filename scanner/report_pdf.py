from __future__ import annotations

import html
import json
from typing import Any


def _text(value: Any) -> str:
    return html.escape(str(value or ""))


def _json(value: Any) -> str:
    return html.escape(json.dumps(value or {}, indent=2, ensure_ascii=False))


def render_report_pdf(report: dict[str, Any]) -> bytes:
    from weasyprint import HTML

    summary = report.get("summary") or {}
    counts = summary.get("counts") or {}
    findings = summary.get("findings") or []
    checks = report.get("checks") or []
    authorization = report.get("authorization") or {}
    authorization_reference = str(authorization.get("reference") or "")
    authorization_label = (
        f"Authorization reference: {_text(authorization_reference)}"
        if authorization_reference and not authorization_reference.startswith("attestation-")
        else f"Authorization attested: {_text(authorization.get('attested_at') or 'recorded in platform')}"
    )
    orchestration = report.get("orchestration") or {}
    next_actions = [item for item in orchestration.get("next_actions") or [] if isinstance(item, dict)][:4]
    actions_html = []
    for action in next_actions:
        actions_html.append(
            f"""
            <li class="action">
              <div class="finding-head">
                <span class="severity severity-{_text(action.get('severity'))}">{_text(str(action.get('severity') or 'info').upper())}</span>
                <span class="muted">{_text(action.get('priority'))} · {_text(action.get('confidence'))} confidence</span>
              </div>
              <h3>{_text(action.get('title'))}</h3>
              <p>{_text(action.get('remediation') or action.get('summary'))}</p>
            </li>
            """
        )
    findings_html = []
    for finding in findings:
        findings_html.append(
            f"""
            <article class="finding">
              <div class="finding-head">
                <span class="severity severity-{_text(finding.get('severity'))}">{_text(str(finding.get('severity') or 'info').upper())}</span>
                <span class="muted">{_text(finding.get('module_name') or finding.get('module') or '')}</span>
              </div>
              <h3>{_text(finding.get('title'))}</h3>
              <p>{_text(finding.get('summary'))}</p>
              {f'<div class="box"><strong>Recommendation</strong><p>{_text(finding.get("recommendation"))}</p></div>' if finding.get('recommendation') else ''}
              {f'<pre>{_json(finding.get("evidence"))}</pre>' if finding.get("evidence") else ''}
            </article>
            """
        )
    checks_html = []
    for check in checks:
        checks_html.append(
            f"""
            <article class="check">
              <div class="finding-head">
                <span class="severity severity-{_text(check.get('severity'))}">{_text(str(check.get('severity') or 'info').upper())}</span>
                <span class="muted">{_text(check.get('status'))} · {_text(check.get('module_name') or check.get('module') or '')}</span>
              </div>
              <h3>{_text(check.get('title'))}</h3>
              <p>{_text(check.get('summary'))}</p>
              {f'<p class="muted"><strong>Next:</strong> {_text(check.get("recommendation"))}</p>' if check.get('recommendation') else ''}
              {f'<pre>{_json(check.get("evidence"))}</pre>' if check.get("evidence") else ''}
            </article>
            """
        )
    document = f"""<!doctype html>
<html><head><meta charset="utf-8"><style>
@page {{ size: A4; margin: 18mm 16mm 18mm 16mm; @top-left {{ content: "VulnCult · Assessment report"; font-size: 8pt; color: #697386; }} @top-right {{ content: string(report-id); font-size: 8pt; color: #697386; }} @bottom-center {{ content: "VulnCult report · " counter(page) " / " counter(pages); font-size: 8pt; color: #697386; }} }}
body {{ font-family: "Helvetica Neue", Arial, sans-serif; color: #14213d; font-size: 10pt; line-height: 1.45; }}
.brand {{ font-size: 18pt; font-weight: 800; letter-spacing: -0.04em; color: #0b1f3a; }}
.kicker {{ font-size: 8pt; text-transform: uppercase; letter-spacing: .14em; color: #2563eb; font-weight: 700; }}
h1 {{ font-size: 22pt; line-height: 1.12; margin: 10mm 0 3mm; letter-spacing: -0.04em; }}
h2 {{ font-size: 13pt; margin: 9mm 0 3mm; border-bottom: 1px solid #dfe5ee; padding-bottom: 2mm; page-break-after: avoid; }}
h3 {{ font-size: 10.5pt; margin: 2mm 0 1mm; page-break-after: avoid; }}
p {{ margin: 1mm 0; orphans: 3; widows: 3; }}
.report-id {{ string-set: report-id content(); }}
.muted {{ color: #697386; font-size: 8.5pt; }}
.meta {{ display: flex; gap: 6mm; margin-top: 4mm; color: #46566e; font-size: 9pt; }}
table {{ width: 100%; border-collapse: collapse; margin-top: 4mm; }}
th, td {{ text-align: left; border-bottom: 1px solid #e6ebf2; padding: 2.5mm 2mm; font-size: 9pt; }}
th {{ color: #697386; font-size: 8pt; text-transform: uppercase; letter-spacing: .06em; }}
.finding, .check, .action {{ border: 1px solid #e1e7f0; border-radius: 2mm; padding: 3.5mm; margin: 3mm 0; page-break-inside: avoid; }}
.finding-head {{ display: flex; justify-content: space-between; align-items: center; margin-bottom: 1mm; }}
.actions {{ list-style: none; padding: 0; margin: 3mm 0 0; }}
.action {{ padding: 3mm; }}
.severity {{ font-size: 7.5pt; font-weight: 800; letter-spacing: .08em; }}
.severity-critical {{ color: #b91c1c; }} .severity-high {{ color: #c2410c; }} .severity-medium {{ color: #a16207; }} .severity-low {{ color: #0369a1; }} .severity-info {{ color: #475569; }}
.box {{ background: #f5f8fc; border-left: 2px solid #2563eb; padding: 2.5mm 3mm; margin-top: 2.5mm; }}
pre {{ background: #f7f9fc; border: 1px solid #e6ebf2; border-radius: 1.5mm; padding: 2.5mm; font-size: 7.5pt; white-space: pre-wrap; word-break: break-word; }}
.summary {{ background: #f5f8fc; color: #14213d; border: 1px solid #dfe5ee; border-left: 4px solid #2563eb; border-radius: 2mm; padding: 5mm; margin-top: 6mm; page-break-inside: avoid; }}
.summary .kicker {{ color: #2563eb; }}
.summary h1 {{ margin: 2mm 0; color: #0b1f3a; font-size: 18pt; }}
.summary p {{ color: #46566e; }}
.footer {{ margin-top: 8mm; color: #697386; font-size: 8pt; }}
</style></head><body>
<div class="brand">VulnCult</div>
<div class="kicker">Authorized vulnerability assessment</div>
<div class="summary">
  <div class="kicker">Security posture</div>
  <h1>{_text(summary.get('headline') or 'Assessment report')}</h1>
  <p>{_text(report.get('target'))} · {_text(report.get('created_at'))}</p>
</div>
<table>
  <tr><th>Report ID</th><th>Profile</th><th>Risk</th><th>Findings</th><th>Checks</th></tr>
  <tr><td>{_text(report.get('id'))}</td><td>{_text(report.get('profile'))}</td><td>{_text(summary.get('risk'))}</td><td>{_text(counts.get('findings'))}</td><td>{_text(counts.get('total'))}</td></tr>
</table>
<div class="meta">
  <span class="report-id">Report {_text(report.get('id'))}</span>
  <span>{authorization_label}</span>
  <span>Policy: {_text(authorization.get('policy_version'))}</span>
</div>
{('<h2>Priority remediation</h2><ol class="actions">' + ''.join(actions_html) + '</ol>') if actions_html else ''}
<h2>Findings</h2>
{''.join(findings_html) if findings_html else '<p class="muted">No findings above the informational threshold.</p>'}
<h2>All checks and evidence</h2>
{''.join(checks_html)}
<div class="footer">Generated by VulnCult for authorized assessment use. Findings describe observations at the recorded time and are subject to the limitations in the report.</div>
</body></html>"""
    return HTML(string=document).write_pdf()
