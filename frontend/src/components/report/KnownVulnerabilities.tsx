import { Link } from 'react-router-dom';
import type { Check, ReportPosture, VulnCve, VulnEvidence } from '../../lib/types';
import { Badge } from '../ui/Badge';
import { Notice } from '../ui/Notice';
import { isUnscoredSeverity, NOT_SCORED_LABEL } from '../../lib/utils';

type Sev = 'critical' | 'high' | 'medium' | 'low';
const sevVariant = (s: string): Sev | 'muted' => (['critical', 'high', 'medium', 'low'].includes(s) ? (s as Sev) : 'muted');

function formatDate(iso: string | null | undefined) {
  if (!iso) return null;
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? iso : d.toLocaleDateString(undefined, { year: 'numeric', month: 'short', day: 'numeric' });
}

function epssText(epss: number | null) {
  if (epss === null || epss === undefined) return null;
  const pct = epss * 100;
  return `EPSS ${pct < 1 ? pct.toFixed(1) : Math.round(pct)}%`;
}

const confidenceLabel: Record<VulnEvidence['confidence'], string> = {
  high: 'high confidence',
  medium: 'medium confidence',
  low: 'uncertain version',
};

function CveRow({ cve }: { cve: VulnCve }) {
  const epss = epssText(cve.epss);
  return (
    <li className="flex flex-wrap items-center gap-x-2 gap-y-1 py-2">
      <Link to={`/intelligence/${encodeURIComponent(cve.cve_id)}`} className="font-mono text-[0.78rem] font-semibold text-brand-600 hover:underline">
        {cve.cve_id}
      </Link>
      <Badge variant={sevVariant(cve.severity)} size="sm" className={isUnscoredSeverity(cve.severity) ? undefined : 'capitalize'}>
        {isUnscoredSeverity(cve.severity) ? NOT_SCORED_LABEL : cve.severity}
        {cve.cvss !== null && cve.cvss !== undefined ? ` ${cve.cvss.toFixed(1)}` : ''}
      </Badge>
      {cve.kev ? (
        <Badge variant="critical" size="sm" className="uppercase">
          <abbr title="On the Known Exploited Vulnerabilities list" className="no-underline">KEV</abbr>
        </Badge>
      ) : null}
      {epss ? (
        <Badge variant="muted" size="sm">
          <abbr title="Exploit Prediction Scoring System: probability of exploitation in the next 30 days" className="no-underline">{epss}</abbr>
        </Badge>
      ) : null}
      <span className="w-full min-w-0 break-words text-[0.75rem] text-muted sm:w-auto sm:flex-1">
        {cve.title}
        {cve.fixed_version ? <span className="text-muted-strong"> · fixed in {cve.fixed_version}</span> : null}
      </span>
    </li>
  );
}

function ProductCard({ check }: { check: Check }) {
  const ev = (check.evidence ?? {}) as Partial<VulnEvidence>;
  const name = ev.product_name || ev.product || check.title;
  const cves = ev.cves ?? [];
  const catalogue = ev.catalogue;
  const synced = formatDate(catalogue?.synced_at);
  const kevCount = ev.kev_count ?? cves.filter((c) => c.kev).length;
  return (
    <article className="min-w-0 rounded-sm border border-line bg-surface p-4">
      <header className="flex flex-wrap items-baseline gap-x-3 gap-y-1">
        <h4 className="text-[0.9rem] font-semibold text-ink">{name}</h4>
        <span className="font-mono text-[0.8rem] text-muted-strong">{ev.version}</span>
        {ev.confidence ? (
          <Badge variant={ev.confidence === 'low' ? 'medium' : 'muted'} size="sm">
            {confidenceLabel[ev.confidence]}
          </Badge>
        ) : null}
        {kevCount ? (
          <Badge variant="critical" size="sm">
            {kevCount} on KEV
          </Badge>
        ) : null}
      </header>
      <p className="mt-1 text-[0.74rem] text-muted">
        Version-based, not proven{ev.source ? ` · detected from ${ev.source}` : ''}
        {ev.recommended_version ? (
          <>
            {' '}· upgrade to <span className="font-mono text-ink">{ev.recommended_version}</span> or later
          </>
        ) : null}
      </p>
      {ev.confidence === 'low' ? (
        <p className="mt-1 text-[0.74rem] text-muted">
          The detected version is uncertain; distributions may backport fixes without changing the version number. Confirm the running version before acting.
        </p>
      ) : null}
      {cves.length ? (
        <ul className="mt-2 divide-y divide-line border-t border-line">
          {cves.map((c) => (
            <CveRow key={c.cve_id} cve={c} />
          ))}
        </ul>
      ) : null}
      {check.locked ? <p className="mt-2 text-[0.74rem] text-muted">More CVEs for this product are in the full report.</p> : null}
      <footer className="mt-2 text-[0.7rem] text-muted">
        {ev.more ? `${ev.more} more matched ${ev.more === 1 ? 'CVE' : 'CVEs'} not listed. ` : ''}
        {synced ? `Catalogue synced ${synced}.` : 'Catalogue not synced yet.'}
        {catalogue?.stale ? <span className="font-semibold text-[var(--severity-medium)]"> Catalogue is out of date; recent CVEs may be missing.</span> : null}
      </footer>
    </article>
  );
}

/**
 * Possible known vulnerabilities: one card per fingerprinted product whose
 * version falls in a catalogue range. These are version matches, never proof.
 */
export function KnownVulnerabilities({ checks, posture }: { checks: Check[]; posture?: ReportPosture }) {
  const vulns = checks.filter((c) => c.id.startsWith('vuln_'));
  if (!vulns.length) return null;
  const totals = posture?.possible_vulns;
  return (
    <section aria-labelledby="known-vulns" className="min-w-0">
      <h3 id="known-vulns" className="text-[0.95rem] font-semibold text-ink">
        Possible known vulnerabilities
      </h3>
      <p className="mt-1 text-[0.78rem] text-muted">
        {totals
          ? `${totals.cves} ${totals.cves === 1 ? 'CVE' : 'CVEs'} across ${totals.products} ${totals.products === 1 ? 'product' : 'products'}, ${totals.kev} of the listed CVEs on the Known Exploited Vulnerabilities list. `
          : ''}
        Matched from the software versions the scan detected: version-based, not proven on the target.
      </p>
      <div className="mt-3 grid min-w-0 gap-3">
        {vulns.map((c) => (
          <ProductCard key={c.id} check={c} />
        ))}
      </div>
      {vulns.some((c) => c.locked) ? (
        <Notice tone="info" className="mt-3" title="Preview">
          The full report lists every matched product and CVE.
        </Notice>
      ) : null}
    </section>
  );
}
