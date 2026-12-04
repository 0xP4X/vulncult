import { useQuery } from '@tanstack/react-query';
import { Link, useParams } from 'react-router-dom';
import type { ReactNode } from 'react';
import { api } from '../lib/api';
import type { AdvisoryDetail, AdvisorySafetyClass } from '../lib/types';
import {
  AdvisorySeverityBadge,
  AdvisoryStatusBadge,
  ExploitedBadge,
} from '../components/AdvisoryBadges';
import { Container } from '../components/ui/Container';
import { ArrowLeft, Fire } from '@phosphor-icons/react';
import { EmptyArt } from '../components/graphics/EmptyArt';
import { cn, formatDay, isUnscoredSeverity, NOT_SCORED_LABEL } from '../lib/utils';

const sourceLabels: Record<string, string> = {
  'cisa-kev': 'CISA KEV',
  nvd: 'NVD',
  osv: 'OSV',
};

const safetyLabels: Record<AdvisorySafetyClass, string> = {
  passive: 'Passive discovery',
  active_safe: 'Active safe',
  lab_only: 'Lab only',
};

function statusLabel(status: string) {
  return status.replace('_', ' ');
}

function Card({
  title,
  children,
}: {
  title: string;
  children: ReactNode;
}) {
  return (
    <section className="rounded-md border border-line bg-surface p-5 shadow-soft sm:p-6">
      <h2 className="flex items-center gap-2 text-[0.85rem] font-semibold text-ink">
        {title}
      </h2>
      <div className="mt-3">{children}</div>
    </section>
  );
}

function MetaRow({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="flex items-baseline justify-between gap-3 py-2 first:pt-0 last:pb-0">
      <dt className="shrink-0 text-muted">{label}</dt>
      <dd className="min-w-0 text-right font-medium text-ink">{children}</dd>
    </div>
  );
}

export function AdvisoryDetailPage() {
  const { cveId = '' } = useParams();
  const advisory = useQuery({
    queryKey: ['advisory', cveId],
    queryFn: () => api.advisory(cveId),
    retry: false,
  });

  if (advisory.isLoading) {
    return (
      <Container className="py-14">
        <div className="h-8 w-40 animate-pulse rounded bg-surface-soft" />
        <div className="mt-6 h-16 w-2/3 animate-pulse rounded bg-surface-soft" />
        <div className="mt-3 h-5 w-1/2 animate-pulse rounded bg-surface-soft" />
        <div className="mt-8 grid gap-5 lg:grid-cols-[minmax(0,2fr)_minmax(280px,1fr)]">
          <div className="h-72 animate-pulse rounded-md bg-surface-soft" />
          <div className="h-72 animate-pulse rounded-md bg-surface-soft" />
        </div>
      </Container>
    );
  }

  if (advisory.isError || !advisory.data) {
    return (
      <Container className="py-16">
        <div className="mx-auto max-w-lg rounded-md border border-line bg-surface p-8 text-center shadow-soft">
          <EmptyArt name="search" className="mx-auto h-16 w-auto" />
          <h1 className="mt-4 text-xl font-bold text-ink">Advisory not found</h1>
          <p className="mt-2 text-sm leading-6 text-muted">
            The catalog does not contain <span className="font-mono">{cveId}</span>. It may be
            awaiting import or was retired.
          </p>
          <Link
            to="/intelligence"
            className="mt-5 inline-flex items-center gap-2 text-sm font-semibold text-brand-600 hover:text-brand-700 dark:text-brand-400"
          >
            Back to intelligence
          </Link>
        </div>
      </Container>
    );
  }

  const data = advisory.data;
  const sourceLabel = sourceLabels[data.source] ?? data.source;
  const references = data.references.filter((reference) => safeExternalUrl(reference.url));

  const published = data.published ? formatDay(data.published) : null;

  return (
    <>
      <section className="border-b border-line bg-surface">
        <Container className="py-8 sm:py-10">
          <Link to="/intelligence" className="inline-flex items-center gap-1.5 text-[0.78rem] font-medium text-muted transition hover:text-ink">
            <ArrowLeft size={14} aria-hidden="true" />
            Advisory catalog
          </Link>
          <div className="mt-4 flex flex-wrap items-center gap-2">
            <span className="font-mono text-[0.85rem] font-medium text-brand-600 dark:text-brand-400">{data.cve_id}</span>
            {data.known_exploited ? <ExploitedBadge ransomware={data.known_ransomware} /> : null}
          </div>
          <h1 className="mt-2 max-w-3xl text-balance font-display text-[1.6rem] font-semibold leading-tight text-ink sm:text-[1.9rem]">
            {data.title}
          </h1>
          <p className="mt-2 text-[0.82rem] text-muted">
            {data.products.length ? `Affects ${data.products.slice(0, 3).map(productLabel).join(', ')}` : 'Affected product not listed'}
            {published ? `. Published ${published}` : ''}. Source: {sourceLabel}.
          </p>
        </Container>
      </section>

      <section className="py-8 sm:py-10">
        <Container>
          <RiskSignals data={data} />
          <Lifecycle status={data.status} checkId={data.check_id} safety={safetyLabels[data.safety_class] ?? data.safety_class} />

          <div className="mt-6 grid gap-6 lg:grid-cols-[minmax(0,2fr)_minmax(280px,1fr)] lg:items-start">
            <div className="space-y-5">
              {data.my_sites?.length ? <MySites sites={data.my_sites} /> : null}
              <Card title="Description">
                <p className="whitespace-pre-line text-[0.88rem] leading-7 text-muted-strong">
                  {data.description || 'The source did not provide a description.'}
                </p>
              </Card>

              {data.required_action ? (
                <Card title="Required action">
                  <div className="flex items-start gap-3 rounded border border-amber-200 bg-amber-50 p-4 text-[0.84rem] leading-6 text-amber-800 dark:border-amber-500/25 dark:bg-amber-500/10 dark:text-amber-200">
                    <span>{data.required_action}</span>
                  </div>
                </Card>
              ) : null}

              <Card title="Affected products and ranges">
                {data.affected.length ? (
                  <div className="divide-y divide-line">
                    {affectedRows(data.affected).map((row, index) => {
                      return (
                        <div
                          key={`${row.identity}-${row.range}-${index}`}
                          className="flex flex-col gap-1 py-3 first:pt-0 last:pb-0 sm:flex-row sm:items-center sm:justify-between sm:gap-4"
                        >
                          <span className="text-[0.82rem] font-semibold text-ink">
                            {row.identity || 'Unspecified product'}
                          </span>
                          <span className="text-[0.75rem] font-medium text-muted">
                            {row.range || 'Version range not listed'}
                          </span>
                        </div>
                      );
                    })}
                  </div>
                ) : (
                  <p className="text-[0.82rem] leading-6 text-muted">
                    The source did not provide affected product ranges. Enrich this record from
                    NVD before implementing a check.
                  </p>
                )}

                {data.fixed_versions.length ? (
                  <div className="mt-4 border-t border-line pt-4">
                    <p className="text-[0.68rem] font-bold tracking-[0.04em] text-muted">
                      Fixed versions
                    </p>
                    <div className="mt-2 flex flex-wrap gap-1.5">
                      {data.fixed_versions.map((version) => (
                        <span
                          key={version}
                          className="rounded border border-line bg-surface px-2 py-0.5 text-[0.66rem] font-medium text-muted"
                        >
                          {version}
                        </span>
                      ))}
                    </div>
                  </div>
                ) : null}
              </Card>

              {data.references.length ? (
                <Card title="References">
                  <ul className="divide-y divide-line">
                    {references.map((reference, index) => {
                      const href = safeExternalUrl(reference.url);
                      if (!href) return null;
                      return (
                      <li key={index} className="py-3">
                        <a
                          href={href}
                          target="_blank"
                          rel="noopener noreferrer"
                          className="flex items-start gap-2 text-[0.8rem] leading-6 text-brand-600 hover:text-brand-700 dark:text-brand-400"
                        >
                          <span className="break-all">{href}</span>
                        </a>
                      </li>
                      );
                    })}
                  </ul>
                </Card>
              ) : null}
            </div>

            <aside className="space-y-4">
              <Card title="Record">
                <dl className="divide-y divide-line text-[0.8rem]">
                  <MetaRow label="Source">{sourceLabel}</MetaRow>
                  <MetaRow label="Published">{formatDay(data.published)}</MetaRow>
                  <MetaRow label="Modified">{formatDay(data.modified)}</MetaRow>
                  <MetaRow label="Weakness">{data.cwe_ids.length ? data.cwe_ids.join(', ') : 'Not listed'}</MetaRow>
                  <MetaRow label="Detection check">
                    {data.check_id ? <span className="font-mono">{data.check_id}</span> : 'Not implemented'}
                  </MetaRow>
                </dl>
                <a
                  href={safeExternalUrl(data.source_url) ?? `https://nvd.nist.gov/vuln/detail/${data.cve_id}`}
                  target="_blank"
                  rel="noreferrer"
                  className="mt-5 inline-flex text-[0.76rem] font-semibold text-brand-600 hover:text-brand-700 dark:text-brand-400"
                >
                  View source record
                </a>
              </Card>

              <div className="rounded-md border border-line bg-surface-soft/60 p-5">
                <p className="flex items-start gap-2 text-[0.74rem] leading-6 text-muted">
                  Only assess systems you own or are explicitly authorized to test.
                </p>
                <p className="mt-3 text-[0.72rem] leading-5 text-muted">
                  Affected ranges include data from{' '}
                  <a href="https://osv.dev" target="_blank" rel="noreferrer" className="font-semibold text-brand-600 hover:underline dark:text-brand-400">OSV</a>, licensed{' '}
                  <a href="https://creativecommons.org/licenses/by/4.0/" target="_blank" rel="noreferrer" className="underline">CC BY 4.0</a>. Exploit probability from{' '}
                  <a href="https://www.first.org/epss/" target="_blank" rel="noreferrer" className="font-semibold text-brand-600 hover:underline dark:text-brand-400">FIRST EPSS</a>.
                </p>
              </div>
            </aside>
          </div>
        </Container>
      </section>
    </>
  );
}

/** The signed-in user's latest scans whose detected version falls in this CVE's range. */
function MySites({ sites }: { sites: NonNullable<AdvisoryDetail['my_sites']> }) {
  return (
    <Card title="Your sites that may be affected">
      <p className="text-[0.76rem] text-muted">From the software versions your latest scans detected: version-based, not proven.</p>
      <ul className="mt-3 divide-y divide-line border-y border-line">
        {sites.map((site) => (
          <li key={`${site.hostname}-${site.run_id}-${site.product}`} className="flex flex-wrap items-baseline gap-x-3 gap-y-1 py-2.5 text-[0.8rem]">
            <Link to={`/runs/${site.run_id}`} className="min-w-0 break-all font-mono font-semibold text-brand-600 hover:underline dark:text-brand-400">
              {site.hostname}
            </Link>
            <span className="text-muted-strong">
              {site.product} <span className="font-mono">{site.version}</span>
              {site.confidence === 'low' ? <span className="text-[var(--severity-medium)]"> (uncertain version)</span> : null}
            </span>
            <span className="text-[0.74rem] text-muted sm:ml-auto">
              {site.fixed_version ? `Fixed in ${site.fixed_version} · ` : ''}scanned {formatDay(site.scanned_at)}
            </span>
          </li>
        ))}
      </ul>
    </Card>
  );
}

function affectedRows(affected: AdvisoryDetail['affected']) {
  return affected.flatMap((product) => {
    const identity = String(product.product ?? product.vendor ?? 'Unspecified product');
    const range = String(product.version_range ?? product.versions ?? '');
    return [{ identity, range }];
  });
}

function safeExternalUrl(value: string) {
  if (!value) return undefined;
  try {
    const url = new URL(value);
    return url.protocol === 'https:' || url.protocol === 'http:' ? url.toString() : undefined;
  } catch {
    return undefined;
  }
}

function Notice({
  tone,
  title,
  body,
}: {
  tone: 'amber' | 'emerald' | 'violet';
  title: string;
  body: string;
}) {
  const tones = {
    amber: 'border-amber-200 bg-amber-50 text-amber-800 dark:border-amber-500/25 dark:bg-amber-500/10 dark:text-amber-200',
    emerald: 'border-emerald-200 bg-emerald-50 text-emerald-800 dark:border-emerald-500/25 dark:bg-emerald-500/10 dark:text-emerald-200',
    violet: 'border-violet-200 bg-violet-50 text-violet-800 dark:border-violet-500/25 dark:bg-violet-500/10 dark:text-violet-200',
  };
  return (
    <div className={`rounded-md border ${tones[tone]} p-4`}>
      <p className="text-[0.82rem] font-bold">{title}</p>
      <p className="mt-0.5 text-[0.78rem] leading-6 opacity-90">{body}</p>
    </div>
  );
}

function productLabel(raw: string) {
  const [vendor, product] = raw.includes(':') ? raw.split(':', 2) : ['', raw];
  const tidy = (v: string) => v.replace(/_/g, ' ');
  return vendor && vendor !== product ? `${tidy(product)} (${tidy(vendor)})` : tidy(product);
}

const severityVar: Record<string, string> = {
  critical: 'var(--severity-critical)',
  high: 'var(--severity-high)',
  medium: 'var(--severity-medium)',
  low: 'var(--severity-low)',
};

/** CVSS gauge, exploit probability and exploitation status side by side. */
function RiskSignals({ data }: { data: AdvisoryDetail }) {
  const cvss = data.cvss_score === null || (data.cvss_score as unknown) === '' ? null : Number(data.cvss_score);
  const color = severityVar[data.severity] ?? 'var(--line-strong)';
  const epss = data.epss_score ? Number(data.epss_score) : null;
  const pct = data.epss_percentile ? Number(data.epss_percentile) : null;
  const r = 40;
  const half = Math.PI * r;
  return (
    <div className="grid gap-px overflow-hidden rounded-md border border-line bg-line md:grid-cols-3">
      <div className="bg-surface p-5">
        <p className="text-[0.78rem] font-medium text-muted">Severity (CVSS)</p>
        <div className="mt-2 flex items-end gap-4">
          <svg viewBox="0 0 100 56" className="w-28" aria-hidden="true">
            <path d={`M10 50 A ${r} ${r} 0 0 1 90 50`} fill="none" stroke="var(--surface-soft)" strokeWidth="9" strokeLinecap="round" />
            {cvss !== null ? (
              <path
                d={`M10 50 A ${r} ${r} 0 0 1 90 50`}
                fill="none"
                stroke={color}
                strokeWidth="9"
                strokeLinecap="round"
                strokeDasharray={`${(cvss / 10) * half} ${half}`}
              />
            ) : null}
          </svg>
          <div>
            <p className="text-[1.6rem] font-semibold leading-none tabular-nums text-ink">{cvss === null ? '—' : cvss.toFixed(1)}</p>
            <p className={cn('mt-1 text-[0.75rem] font-medium', !isUnscoredSeverity(data.severity) && 'capitalize')} style={{ color }}>
              {isUnscoredSeverity(data.severity) ? NOT_SCORED_LABEL : data.severity}
            </p>
          </div>
        </div>
        {data.cvss_vector ? <p className="mt-3 truncate font-mono text-[0.68rem] text-muted">{data.cvss_vector}</p> : null}
      </div>

      <div className="bg-surface p-5">
        <p className="text-[0.78rem] font-medium text-muted">Exploit probability (EPSS)</p>
        {epss !== null ? (
          <>
            <p className="mt-2 text-[1.6rem] font-semibold leading-none tabular-nums text-ink">
              {(epss * 100).toFixed(epss < 0.01 ? 2 : 1)}%
            </p>
            <p className="mt-1 text-[0.75rem] text-muted">chance of exploitation in the next 30 days</p>
            {pct !== null ? (
              <div className="mt-3">
                <div className="relative h-2 rounded-full bg-surface-soft">
                  <span className="absolute inset-y-0 left-0 rounded-full bg-brand-400" style={{ width: `${pct * 100}%` }} />
                </div>
                <p className="mt-1.5 text-[0.72rem] text-muted">Higher than {(pct * 100).toFixed(pct > 0.99 ? 1 : 0)}% of scored CVEs</p>
              </div>
            ) : null}
          </>
        ) : (
          <p className="mt-2 text-[0.82rem] text-muted">No EPSS score recorded yet.</p>
        )}
      </div>

      <div className="bg-surface p-5">
        <p className="text-[0.78rem] font-medium text-muted">Exploitation in the wild</p>
        {data.known_exploited ? (
          <div className="mt-2 flex items-start gap-3">
            <span className="flex size-10 shrink-0 items-center justify-center rounded-full text-[var(--severity-critical)]" style={{ background: 'color-mix(in srgb, var(--severity-critical) 14%, var(--surface))' }}>
              <Fire size={20} weight="duotone" aria-hidden="true" />
            </span>
            <div className="text-[0.8rem] leading-5">
              <p className="font-semibold text-ink">Listed in CISA KEV</p>
              <p className="text-muted">
                {data.exploit_added ? `Added ${formatDay(data.exploit_added)}` : 'Date not recorded'}
                {data.known_ransomware ? '. Used in ransomware campaigns.' : '.'}
              </p>
              {data.kev_due_date ? <p className="text-muted">Federal fix deadline {formatDay(data.kev_due_date)}.</p> : null}
            </div>
          </div>
        ) : (
          <p className="mt-2 text-[0.82rem] leading-5 text-muted">Not listed as known exploited. That can change; the catalog re-checks CISA KEV.</p>
        )}
      </div>
    </div>
  );
}

const lifecycleSteps = [
  { key: 'imported', label: 'Imported', body: 'Metadata only. Does not mean any target is affected.' },
  { key: 'reviewed', label: 'Reviewed', body: 'Triage completed by the VulnCult team.' },
  { key: 'check_ready', label: 'Check ready', body: 'An automated detection check exists.' },
  { key: 'lab_verified', label: 'Lab verified', body: 'Proven against a controlled lab target.' },
];

/** Where this advisory sits in the catalog workflow. */
function Lifecycle({ status, checkId, safety }: { status: string; checkId: string; safety: string }) {
  const current = lifecycleSteps.findIndex((step) => step.key === status);
  if (status === 'retired') {
    return (
      <p className="mt-5 rounded-md border border-line bg-surface px-4 py-3 text-[0.8rem] text-muted">
        This advisory is retired from the catalog and no longer checked.
      </p>
    );
  }
  return (
    <div className="mt-5 rounded-md border border-line bg-surface p-5">
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <p className="text-[0.85rem] font-semibold text-ink">Catalog workflow</p>
        <p className="text-[0.75rem] text-muted">
          {checkId ? (
            <>
              Check <span className="font-mono text-ink">{checkId}</span>, safety class {safety.toLowerCase()}
            </>
          ) : (
            'No detection check yet'
          )}
        </p>
      </div>
      <ol className="mt-4 grid gap-3 sm:grid-cols-4">
        {lifecycleSteps.map((step, i) => {
          const done = i <= current;
          return (
            <li key={step.key} className="relative">
              <div className="flex items-center gap-2">
                <span
                  className={cn(
                    'flex size-6 shrink-0 items-center justify-center rounded-full border text-[0.7rem] font-semibold',
                    i === current
                      ? 'border-brand-500 bg-brand-500 text-white'
                      : done
                        ? 'border-brand-400 text-brand-600 dark:text-brand-300'
                        : 'border-line-strong text-muted',
                  )}
                  aria-current={i === current ? 'step' : undefined}
                >
                  {i + 1}
                </span>
                <span className={cn('text-[0.8rem] font-semibold', done ? 'text-ink' : 'text-muted')}>{step.label}</span>
                {i < lifecycleSteps.length - 1 ? (
                  <span className={cn('hidden h-px flex-1 sm:block', i < current ? 'bg-brand-400' : 'bg-line')} aria-hidden="true" />
                ) : null}
              </div>
              <p className="mt-1.5 pl-8 text-[0.72rem] leading-5 text-muted">{step.body}</p>
            </li>
          );
        })}
      </ol>
    </div>
  );
}
