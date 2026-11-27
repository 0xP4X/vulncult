import { useDeferredValue, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Link } from 'react-router-dom';
import { api } from '../lib/api';
import type { AdvisorySummary } from '../lib/types';
import {
  AdvisorySeverityBadge,
  AdvisoryStatusBadge,
  ExploitedBadge,
} from '../components/AdvisoryBadges';
import { Button } from '../components/ui/Button';
import { Container } from '../components/ui/Container';
import { PageHero } from '../components/ui/PageHero';
import { cn, formatDay } from '../lib/utils';


const pageSize = 30;

const severityOptions = [
  { value: '', label: 'All severities' },
  { value: 'critical', label: 'Critical' },
  { value: 'high', label: 'High' },
  { value: 'medium', label: 'Medium' },
  { value: 'low', label: 'Low' },
  { value: 'unknown', label: 'Not scored' },
];

const statusOptions = [
  { value: '', label: 'All workflow states' },
  { value: 'imported', label: 'Metadata only' },
  { value: 'reviewed', label: 'Reviewed' },
  { value: 'check_ready', label: 'Check ready' },
  { value: 'lab_verified', label: 'Validated' },
  { value: 'retired', label: 'Retired' },
];

export function IntelligencePage() {
  const [query, setQuery] = useState('');
  const [severity, setSeverity] = useState('');
  const [status, setStatus] = useState('');
  const [knownExploited, setKnownExploited] = useState(false);
  const [limit, setLimit] = useState(pageSize);
  const deferredQuery = useDeferredValue(query.trim());

  const advisories = useQuery({
    queryKey: ['advisories', deferredQuery, severity, status, knownExploited, limit],
    queryFn: () =>
      api.advisories({
        q: deferredQuery || undefined,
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
      label: 'With checks',
      value: stats ? stats.with_checks.toLocaleString() : '—',
      detail: 'Automated detection',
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
        <Container className="grid overflow-hidden rounded-sm border border-line bg-surface sm:grid-cols-2 sm:divide-x lg:grid-cols-4">
          {statCards.map((card) => (
            <div key={card.label} className="bg-surface px-4 py-3">
              <p className="font-mono text-[1.05rem] font-medium leading-none text-ink">{card.value}</p>
              <p className="mt-1 text-[0.78rem] font-semibold text-muted-strong">{card.label}</p>
              <p className="mt-0.5 text-[0.7rem] text-muted">{card.detail}</p>
            </div>
          ))}
        </Container>
      </section>

      <section className="py-10 sm:py-12">
        <Container>
          <div className="surface-card p-3 sm:p-4">
            <div className="flex flex-col gap-2.5 xl:flex-row xl:items-center">
              <label className="relative min-w-0 flex-1">
                <span className="sr-only">Search advisories</span>
                
                <input
                  type="search"
                  value={query}
                  onChange={(event) => {
                    setQuery(event.target.value);
                    setLimit(pageSize);
                  }}
                  placeholder="Search CVE, product or description"
                  className="h-10 w-full rounded-sm border border-line bg-canvas pl-10 pr-3 text-[0.8rem] font-medium text-ink outline-none transition placeholder:text-muted/70 focus:border-brand-400 focus:ring-2 focus:ring-brand-100 dark:bg-white/[0.03] dark:focus:border-brand-500/60 dark:focus:ring-brand-500/20"
                />
              </label>

              <div className="flex flex-wrap items-center gap-2">
                <label className="relative">
                  <span className="sr-only">Filter by severity</span>
                  
                  <select
                    value={severity}
                    onChange={(event) => {
                      setSeverity(event.target.value);
                      setLimit(pageSize);
                    }}
                    className="h-10 appearance-none rounded-sm border border-line bg-surface pl-9 pr-8 text-[0.78rem] font-medium text-muted-strong outline-none transition focus:border-brand-400 focus:ring-2 focus:ring-brand-100 dark:bg-white/[0.03] dark:focus:border-brand-500/60 dark:focus:ring-brand-500/20"
                  >
                    {severityOptions.map((option) => (
                      <option key={option.value} value={option.value}>
                        {option.label}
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
                    className="h-10 appearance-none rounded-sm border border-line bg-surface px-3 pr-8 text-[0.78rem] font-medium text-muted-strong outline-none transition focus:border-brand-400 focus:ring-2 focus:ring-brand-100 dark:bg-white/[0.03] dark:focus:border-brand-500/60 dark:focus:ring-brand-500/20"
                  >
                    {statusOptions.map((option) => (
                      <option key={option.value} value={option.value}>
                        {option.label}
                      </option>
                    ))}
                  </select>
                </label>

                <button
                  type="button"
                  onClick={() => {
                    setKnownExploited((value) => !value);
                    setLimit(pageSize);
                  }}
                  aria-pressed={knownExploited}
                  className={cn(
                    'inline-flex h-10 items-center gap-2 rounded-sm border px-3 text-[0.78rem] font-medium transition',
                    knownExploited
                      ? 'border-red-200 bg-red-50 text-red-700 dark:border-red-500/25 dark:bg-red-500/10 dark:text-red-300'
                      : 'border-line bg-surface text-muted-strong hover:bg-surface-soft',
                  )}
                >
                  
                  Known exploited
                </button>

                {hasFilters ? (
                  <button
                    type="button"
                    onClick={resetFilters}
                    className="inline-flex h-10 items-center gap-2 rounded-sm px-2.5 text-[0.78rem] font-medium text-muted transition hover:text-ink"
                  >
                    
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
            <div className="mt-5 rounded-md border border-red-200 bg-red-50 p-6 text-sm font-medium text-red-700 dark:border-red-500/25 dark:bg-red-500/10 dark:text-red-300">
              Could not load the advisory catalog. Refresh and try again.
            </div>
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
              <span className="flex h-12 w-12 items-center justify-center rounded-full bg-surface-soft text-muted">
                
              </span>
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
        <span>Severity</span>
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
                    {advisory.products[0]}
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
              <AdvisorySeverityBadge severity={advisory.severity} score={advisory.cvss_score} />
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
              
            </div>
          </Link>
        ))}
      </div>
    </div>
  );
}
