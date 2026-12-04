import { ArrowCounterClockwise, CaretRight, Fire, Info } from '@phosphor-icons/react';
import { SearchInput } from '../components/SearchInput';
import { EmptyArt } from '../components/graphics/EmptyArt';
import { Notice } from '../components/ui/Notice';
import { useDeferredValue, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Link } from 'react-router-dom';
import { api } from '../lib/api';
import type { AdvisorySort, AdvisorySummary } from '../lib/types';
import {
  AdvisorySeverityBadge,
  AdvisoryStatusBadge,
  ExploitedBadge,
} from '../components/AdvisoryBadges';
import { Button } from '../components/ui/Button';
import { Container } from '../components/ui/Container';
import { PageHero } from '../components/ui/PageHero';
import { cn, formatDay, NOT_SCORED_LABEL } from '../lib/utils';


const pageSize = 30;

const severityOptions = [
  { value: '', label: 'All severities' },
  { value: 'critical', label: 'Critical' },
  { value: 'high', label: 'High' },
  { value: 'medium', label: 'Medium' },
  { value: 'low', label: 'Low' },
  { value: 'unknown', label: NOT_SCORED_LABEL },
];

const statusOptions = [
  { value: '', label: 'All workflow states' },
  { value: 'imported', label: 'Metadata only' },
  { value: 'reviewed', label: 'Reviewed' },
  { value: 'check_ready', label: 'Check ready' },
  { value: 'lab_verified', label: 'Validated' },
  { value: 'retired', label: 'Retired' },
];

const sortOptions: { value: AdvisorySort; label: string }[] = [
  { value: 'severity', label: 'Most severe first' },
  { value: 'cvss', label: 'Highest CVSS' },
  { value: 'epss', label: 'Most likely to be exploited (EPSS)' },
  { value: 'exploited', label: 'Known exploited first' },
  { value: 'newest', label: 'Newest' },
  { value: 'oldest', label: 'Oldest' },
];

export function IntelligencePage() {
  const [query, setQuery] = useState('');
  const [sort, setSort] = useState<AdvisorySort>('severity');
  const [severity, setSeverity] = useState('');
  const [status, setStatus] = useState('');
  const [knownExploited, setKnownExploited] = useState(false);
  const [limit, setLimit] = useState(pageSize);
  const deferredQuery = useDeferredValue(query.trim());

  const advisories = useQuery({
    queryKey: ['advisories', deferredQuery, sort, severity, status, knownExploited, limit],
    queryFn: () =>
      api.advisories({
        q: deferredQuery || undefined,
        sort,
        severity: severity || undefined,
        status: status || undefined,
        known_exploited: knownExploited || undefined,
        limit,
      }),
    placeholderData: (previous) => previous,
  });

  const stats = advisories.data?.stats;
  const results = advisories.data?.results ?? [];
  const total = advisories.data?.count ?? 0;
  const hasFilters = Boolean(query || severity || status || knownExploited);

  const statCards = [
    {
      label: 'Catalogued',
      value: stats ? stats.total.toLocaleString() : '—',
      detail: 'Cross-vendor CVE metadata',
    },
    {
      label: 'Known exploited',
      value: stats ? stats.known_exploited.toLocaleString() : '—',
      detail: 'CISA KEV listed',
    },
    {
      label: 'Detectable by version',
      value: stats ? (stats.version_detectable ?? stats.with_checks).toLocaleString() : '—',
      detail: 'Possible, not proven',
    },
    {
      label: 'Validated',
      value: stats ? stats.lab_verified.toLocaleString() : '—',
      detail: 'Proof completed',
    },
  ];

  function resetFilters() {
    setQuery('');
    setSeverity('');
    setStatus('');
    setKnownExploited(false);
    setLimit(pageSize);
  }

  return (
    <>
      <PageHero
        eyebrow="Vulnerability intelligence"
        title="Advisory catalog"
        description="Authoritative CVE metadata from NVD, CISA KEV and FIRST EPSS. Catalog entries describe intelligence; only an assessment against your target establishes exposure."
      />

      <section className="border-b border-line bg-surface">
        <Container className="grid gap-6 py-6 lg:grid-cols-[minmax(0,1fr)_16rem] lg:items-center">
          <CoverageLadder
            total={stats?.total ?? 0}
            versionDetectable={stats?.version_detectable ?? 0}
            proofChecks={stats?.proof_checks ?? 0}
            verified={stats?.lab_verified ?? 0}
          />
          <button
            type="button"
            onClick={() => {
              setKnownExploited((value) => !value);
              setLimit(pageSize);
            }}
            aria-pressed={knownExploited}
            className={cn(
              'flex items-center gap-3 rounded-md border p-4 text-left transition',
              knownExploited ? 'border-[var(--severity-critical)]' : 'border-line hover:border-line-strong',
            )}
            style={{ background: 'color-mix(in srgb, var(--severity-critical) 6%, var(--surface))' }}
          >
            <span className="flex size-10 shrink-0 items-center justify-center rounded-full text-[var(--severity-critical)]" style={{ background: 'color-mix(in srgb, var(--severity-critical) 14%, var(--surface))' }}>
              <Fire size={20} weight="duotone" aria-hidden="true" />
            </span>
            <span className="min-w-0">
              <span className="block text-[1.3rem] font-semibold leading-none tabular-nums text-ink">
                {stats ? stats.known_exploited.toLocaleString() : '—'}
              </span>
              <span className="mt-1 block text-[0.75rem] text-muted-strong">
                {knownExploited ? 'Showing known exploited only' : 'Known exploited (CISA KEV)'}
              </span>
              {stats?.kev_detectable !== undefined ? (
                <span className="mt-0.5 block text-[0.7rem] text-muted">
                  {stats.kev_detectable.toLocaleString()} detectable by VulnCult
                </span>
              ) : null}
            </span>
          </button>
        </Container>
      </section>

      <section className="py-10 sm:py-12">
        <Container>
          <div className="surface-card p-3 sm:p-4">
            <div className="flex flex-col gap-2.5 xl:flex-row xl:items-center">
              <SearchInput
                className="max-w-none flex-1"
                value={query}
                onChange={(value) => {
                  setQuery(value);
                  setLimit(pageSize);
                }}
                placeholder="Search CVE, product or description"
                label="Search advisories"
              />

              <div className="flex flex-wrap items-center gap-2">
                <div className="flex flex-wrap gap-1" role="group" aria-label="Filter by severity">
                  {severityOptions.map((option) => (
                    <button
                      key={option.value || 'all'}
                      type="button"
                      aria-pressed={severity === option.value}
                      onClick={() => {
                        setSeverity(option.value);
                        setLimit(pageSize);
                      }}
                      className={cn(
                        'inline-flex h-9 items-center gap-1.5 rounded-sm px-2.5 text-[0.76rem] font-medium transition',
                        severity === option.value ? 'bg-brand-500 text-white' : 'bg-surface-soft text-muted-strong hover:text-ink',
                      )}
                    >
                      {option.value && option.value !== 'unknown' ? (
                        <span className="size-1.5 rounded-full" style={{ background: severity === option.value ? '#fff' : `var(--severity-${option.value})` }} aria-hidden="true" />
                      ) : null}
                      {option.value ? option.label : 'All'}
                    </button>
                  ))}
                </div>

                <label>
                  <span className="sr-only">Sort advisories</span>
                  <select
                    value={sort}
                    onChange={(event) => {
                      setSort(event.target.value as AdvisorySort);
                      setLimit(pageSize);
                    }}
                    className="h-9 appearance-none rounded-sm border border-line bg-surface px-3 pr-8 text-[0.78rem] font-medium text-muted-strong outline-none transition focus:border-brand-400 focus:ring-2 focus:ring-brand-100 dark:bg-white/[0.03] dark:focus:border-brand-500/60 dark:focus:ring-brand-500/20"
                  >
                    {sortOptions.map((option) => (
                      <option key={option.value} value={option.value}>
                        Sort: {option.label}
                      </option>
                    ))}
                  </select>
                </label>

                <label>
                  <span className="sr-only">Filter by workflow state</span>
                  <select
                    value={status}
                    onChange={(event) => {
                      setStatus(event.target.value);
                      setLimit(pageSize);
                    }}
                    className="h-9 appearance-none rounded-sm border border-line bg-surface px-3 pr-8 text-[0.78rem] font-medium text-muted-strong outline-none transition focus:border-brand-400 focus:ring-2 focus:ring-brand-100 dark:bg-white/[0.03] dark:focus:border-brand-500/60 dark:focus:ring-brand-500/20"
                  >
                    {statusOptions.map((option) => (
                      <option key={option.value} value={option.value}>
                        {option.label}
                      </option>
                    ))}
                  </select>
                </label>


                {hasFilters ? (
                  <button
                    type="button"
                    onClick={resetFilters}
                    className="inline-flex h-9 items-center gap-1.5 rounded-sm px-2.5 text-[0.78rem] font-medium text-muted transition hover:text-ink"
                  >
                    <ArrowCounterClockwise size={14} aria-hidden="true" />
                    Reset
                  </button>
                ) : null}
              </div>
            </div>

            <div className="mt-3 flex flex-wrap items-center justify-between gap-2 border-t border-line pt-3 text-[0.72rem] font-medium text-muted">
              <span>
                {advisories.isFetching && !advisories.isLoading
                  ? 'Refreshing catalog…'
                  : `${total.toLocaleString()} ${total === 1 ? 'advisory' : 'advisories'} matched`}
              </span>
              <span>Metadata only is not a confirmed finding.</span>
            </div>
          </div>

          {advisories.isError ? (
            <Notice tone="error">Could not load the advisory catalog. Refresh and try again.</Notice>
          ) : advisories.isLoading ? (
            <div className="mt-5 space-y-2 surface-card p-3">
              {Array.from({ length: 6 }).map((_, index) => (
                <div
                  key={index}
                  className="h-[74px] animate-pulse rounded bg-surface-soft"
                  aria-hidden="true"
                />
              ))}
              <span className="sr-only">Loading advisory catalog</span>
            </div>
          ) : results.length ? (
            <>
              <AdvisoryTable advisories={results} />
              <div className="mt-5 flex flex-col items-center gap-2">
                {total > results.length ? (
                  <Button
                    type="button"
                    variant="secondary"
                    size="sm"
                    onClick={() => setLimit((value) => value + pageSize)}
                    disabled={advisories.isFetching}
                  >
                    Load more advisories
                  </Button>
                ) : null}
                <span className="text-[0.72rem] font-medium text-muted">
                  Showing {results.length.toLocaleString()} of {total.toLocaleString()}
                </span>
              </div>
            </>
          ) : (
            <div className="mt-5 flex flex-col items-center justify-center gap-2 rounded-md border border-dashed border-line-strong bg-surface px-6 py-14 text-center">
              <EmptyArt name="search" className="h-16 w-auto" />
              <p className="text-[0.875rem] font-semibold text-ink">No advisories match these filters</p>
              <p className="max-w-sm text-[0.82rem] leading-6 text-muted">
                Try a broader search, or import additional records with the catalog commands.
              </p>
              {hasFilters ? (
                <Button type="button" variant="secondary" size="sm" onClick={resetFilters}>
                  Clear filters
                </Button>
              ) : null}
            </div>
          )}

          <p className="mt-6 flex items-start gap-2 text-[0.8rem] leading-5 text-muted">
            <Info size={16} weight="duotone" className="mt-0.5 shrink-0 text-brand-500" aria-hidden="true" />
            <span>
              Imported advisories describe known vulnerabilities. A detection check is only
              marked ready after implementation, and lab verified after a controlled proof.
            </span>
          </p>
        </Container>
      </section>
    </>
  );
}

function AdvisoryTable({ advisories }: { advisories: AdvisorySummary[] }) {
  return (
    <div className="mt-5 overflow-hidden surface-card">
      <div className="hidden grid-cols-[minmax(0,2.15fr)_minmax(0,1.25fr)_0.6fr_0.85fr_0.65fr_auto] gap-4 border-b border-line bg-surface-soft/60 px-4 py-2 text-[0.7rem] font-semibold tracking-normal text-muted lg:grid">
        <span>Advisory</span>
        <span>Products</span>
        <span>CVSS</span>
        <span>Workflow</span>
        <span>Published</span>
        <span className="w-5" />
      </div>
      <div className="divide-y divide-line">
        {advisories.map((advisory) => (
          <Link
            key={advisory.cve_id}
            to={`/intelligence/${advisory.cve_id}`}
            className="group block px-4 py-3 transition hover:bg-surface-soft/70 lg:grid lg:grid-cols-[minmax(0,2.15fr)_minmax(0,1.25fr)_0.6fr_0.85fr_0.65fr_auto] lg:items-center lg:gap-4"
          >
            <div className="min-w-0">
              <div className="flex flex-wrap items-center gap-2">
                <span className="font-mono text-[0.75rem] font-medium text-brand-600 dark:text-brand-400">
                  {advisory.cve_id}
                </span>
                {advisory.known_exploited ? (
                  <ExploitedBadge ransomware={advisory.known_ransomware} />
                ) : null}
              </div>
              <p className="mt-1 line-clamp-2 text-[0.85rem] font-medium leading-5 text-ink">
                {advisory.title}
              </p>
              <div className="mt-2 flex flex-wrap items-center gap-2 lg:hidden">
                <AdvisorySeverityBadge severity={advisory.severity} score={advisory.cvss_score} />
                <AdvisoryStatusBadge status={advisory.status} />
              </div>
            </div>

            <div className="mt-2 min-w-0 text-[0.78rem] leading-5 text-muted lg:mt-0">
              {advisory.products.length ? (
                <>
                  <span className="line-clamp-1 font-medium text-muted-strong">
                    {productName(advisory.products[0])}
                  </span>
                  {advisory.products.length > 1 ? (
                    <span className="text-[0.68rem] text-muted">
                      +{advisory.products.length - 1} more
                    </span>
                  ) : null}
                </>
              ) : (
                <span>Not listed</span>
              )}
            </div>

            <div className="hidden lg:block">
              <CvssMeter score={advisory.cvss_score} severity={advisory.severity} />
            </div>
            <div className="hidden lg:block">
              <AdvisoryStatusBadge status={advisory.status} />
            </div>
            <span className="hidden text-[0.75rem] text-muted lg:block">
              {formatDay(advisory.published)}
            </span>
            <div className="mt-2 flex items-center justify-between gap-2 lg:mt-0 lg:justify-end">
              <span className="text-[0.72rem] font-medium text-muted lg:hidden">
                {formatDay(advisory.published)}
              </span>
              <CaretRight size={14} className="text-muted transition group-hover:translate-x-0.5 group-hover:text-ink" aria-hidden="true" />
            </div>
          </Link>
        ))}
      </div>
    </div>
  );
}

/** "vendor:product" → "product (vendor)" */
function productName(raw: string) {
  const [vendor, product] = raw.includes(':') ? raw.split(':', 2) : ['', raw];
  const tidy = (v: string) => v.replace(/_/g, ' ');
  return vendor && vendor !== product ? `${tidy(product)} (${tidy(vendor)})` : tidy(product);
}

const cvssColor: Record<string, string> = {
  critical: 'var(--severity-critical)',
  high: 'var(--severity-high)',
  medium: 'var(--severity-medium)',
  low: 'var(--severity-low)',
};

/** CVSS as ten segments filled to the score, in the severity colour. */
function CvssMeter({ score, severity }: { score: number | string | null; severity: string }) {
  const value = score === null || score === '' ? null : Number(score);
  const color = cvssColor[severity] ?? 'var(--line-strong)';
  if (value === null || Number.isNaN(value)) {
    return <span className="text-[0.75rem] text-muted">{NOT_SCORED_LABEL}</span>;
  }
  return (
    <span className="flex items-center gap-2" title={`CVSS ${value.toFixed(1)}, ${severity}`}>
      <span className="w-7 text-[0.8rem] font-semibold tabular-nums text-ink">{value.toFixed(1)}</span>
      <span className="flex gap-[2px]" aria-hidden="true">
        {Array.from({ length: 10 }, (_, i) => (
          <span
            key={i}
            className="h-3 w-[4px] rounded-[1px]"
            style={{ background: i < Math.round(value) ? color : 'var(--surface-soft)' }}
          />
        ))}
      </span>
    </span>
  );
}

/** Catalogued → detectable by version → provable by a safe check → verified in the lab. */
function CoverageLadder({
  total,
  versionDetectable,
  proofChecks,
  verified,
}: {
  total: number;
  versionDetectable: number;
  proofChecks: number;
  verified: number;
}) {
  const rungs = [
    { label: 'Catalogued', detail: 'NVD, OSV, CISA KEV and FIRST EPSS', value: total },
    { label: 'Detectable by version', detail: 'Flagged as possible when a scan sees an affected version', value: versionDetectable },
    { label: 'Provable by a safe check', detail: 'A proof template can confirm it', value: proofChecks },
    { label: 'Lab verified', detail: 'Proof confirmed against a controlled target', value: verified },
  ];
  return (
    <div>
      <p className="text-[0.85rem] font-semibold text-ink">From intelligence to evidence</p>
      <ol className="mt-3 space-y-2.5">
        {rungs.map((rung, i) => {
          const pct = total ? (rung.value / total) * 100 : 0;
          return (
            <li key={rung.label} className="grid grid-cols-[minmax(0,11rem)_minmax(0,1fr)_3.5rem] items-center gap-3">
              <span className="min-w-0">
                <span className="block truncate text-[0.78rem] font-medium text-ink">{rung.label}</span>
                <span className="block truncate text-[0.7rem] text-muted">{rung.detail}</span>
              </span>
              <span className="h-2.5 overflow-hidden rounded-full bg-surface-soft">
                <span
                  className="block h-full rounded-full"
                  style={{ width: `${Math.max(rung.value ? 1.5 : 0, pct)}%`, background: ['var(--brand-300)', 'var(--brand-400)', 'var(--brand-500)', 'var(--brand-600)'][i] }}
                />
              </span>
              <span className="text-right text-[0.8rem] font-semibold tabular-nums text-ink">{rung.value.toLocaleString()}</span>
            </li>
          );
        })}
      </ol>
    </div>
  );
}
