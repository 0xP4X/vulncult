import { useDeferredValue, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Link } from 'react-router-dom';
import {
  ArrowUpRight,
  SealCheck,
  Database,
  Flask,
  MagnifyingGlass,
  ShieldWarning,
  ShieldCheck,
  SlidersHorizontal,
  X,
} from '@phosphor-icons/react';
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
      icon: Database,
      tone: 'text-brand-600 bg-brand-50 dark:bg-white/5 dark:text-brand-300',
    },
    {
      label: 'Known exploited',
      value: stats ? stats.known_exploited.toLocaleString() : '—',
      detail: 'CISA KEV listed',
      icon: ShieldWarning,
      tone: 'text-red-600 bg-red-50 dark:bg-red-500/10 dark:text-red-300',
    },
    {
      label: 'With checks',
      value: stats ? stats.with_checks.toLocaleString() : '—',
      detail: 'Automated detection',
      icon: SealCheck,
      tone: 'text-violet-600 bg-violet-50 dark:bg-violet-500/10 dark:text-violet-300',
    },
    {
      label: 'Validated',
      value: stats ? stats.lab_verified.toLocaleString() : '—',
      detail: 'Proof completed',
      icon: Flask,
      tone: 'text-emerald-600 bg-emerald-50 dark:bg-emerald-500/10 dark:text-emerald-300',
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
        title="A cross-vendor advisory catalog."
        description="CVE metadata from CISA KEV and NVD with product ranges, exploitation status and an explicit verification workflow. A catalogued advisory is intelligence, not a confirmed finding."
      />

      <section className="border-b border-line bg-surface">
        <Container className="grid gap-4 py-8 sm:grid-cols-2 lg:grid-cols-4">
          {statCards.map((card) => (
            <div key={card.label} className="flex items-center gap-3.5">
              <span
                className={cn(
                  'flex h-11 w-11 shrink-0 items-center justify-center rounded-md',
                  card.tone,
                )}
              >
                <card.icon className="h-5 w-5" />
              </span>
              <div>
                <p className="text-[1.35rem] font-bold leading-none text-ink">{card.value}</p>
                <p className="mt-1 text-[0.76rem] font-semibold text-muted-strong">{card.label}</p>
                <p className="text-[0.68rem] text-muted">{card.detail}</p>
              </div>
            </div>
          ))}
        </Container>
      </section>

      <section className="py-12 sm:py-14">
        <Container>
          <div className="rounded-md border border-line bg-surface p-3 shadow-soft sm:p-4">
            <div className="flex flex-col gap-2.5 xl:flex-row xl:items-center">
              <label className="relative min-w-0 flex-1">
                <span className="sr-only">Search advisories</span>
                <MagnifyingGlass className="pointer-events-none absolute left-3.5 top-1/2 h-4 w-4 -translate-y-1/2 text-muted" />
                <input
                  type="search"
                  value={query}
                  onChange={(event) => {
                    setQuery(event.target.value);
                    setLimit(pageSize);
                  }}
                  placeholder="Search CVE, product or description"
                  className="h-11 w-full rounded border border-line bg-canvas pl-10 pr-3 text-[0.82rem] font-medium text-ink outline-none transition placeholder:text-muted/70 focus:border-brand-400 focus:ring-2 focus:ring-brand-100 dark:bg-white/[0.03] dark:focus:border-brand-500/60 dark:focus:ring-brand-500/20"
                />
              </label>

              <div className="flex flex-wrap items-center gap-2">
                <label className="relative">
                  <span className="sr-only">Filter by severity</span>
                  <SlidersHorizontal className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-muted" />
                  <select
                    value={severity}
                    onChange={(event) => {
                      setSeverity(event.target.value);
                      setLimit(pageSize);
                    }}
                    className="h-11 appearance-none rounded border border-line bg-surface pl-9 pr-8 text-[0.78rem] font-semibold text-muted-strong outline-none transition focus:border-brand-400 focus:ring-2 focus:ring-brand-100 dark:bg-white/[0.03] dark:focus:border-brand-500/60 dark:focus:ring-brand-500/20"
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
                    className="h-11 appearance-none rounded border border-line bg-surface px-3 pr-8 text-[0.78rem] font-semibold text-muted-strong outline-none transition focus:border-brand-400 focus:ring-2 focus:ring-brand-100 dark:bg-white/[0.03] dark:focus:border-brand-500/60 dark:focus:ring-brand-500/20"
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
                    'inline-flex h-11 items-center gap-2 rounded border px-3 text-[0.78rem] font-semibold transition',
                    knownExploited
                      ? 'border-red-200 bg-red-50 text-red-700 dark:border-red-500/25 dark:bg-red-500/10 dark:text-red-300'
                      : 'border-line bg-surface text-muted-strong hover:bg-surface-soft',
                  )}
                >
                  <ShieldWarning className="h-4 w-4" />
                  Known exploited
                </button>

                {hasFilters ? (
                  <button
                    type="button"
                    onClick={resetFilters}
                    className="inline-flex h-11 items-center gap-1.5 rounded px-2.5 text-[0.76rem] font-semibold text-muted transition hover:text-ink"
                  >
                    <X className="h-3.5 w-3.5" />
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
            <div className="mt-5 space-y-2 rounded-md border border-line bg-surface p-3 shadow-soft">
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
                <MagnifyingGlass className="h-5 w-5" />
              </span>
              <p className="text-sm font-bold text-ink">No advisories match these filters</p>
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

          <p className="mt-6 flex items-start gap-2 text-[0.78rem] leading-6 text-muted">
            <ShieldCheck className="mt-0.5 h-4 w-4 shrink-0 text-emerald-600" />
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
    <div className="mt-5 overflow-hidden rounded-md border border-line bg-surface shadow-soft">
      <div className="hidden grid-cols-[minmax(0,2.15fr)_minmax(0,1.25fr)_0.6fr_0.85fr_0.65fr_auto] gap-4 border-b border-line bg-surface-soft/60 px-5 py-3 text-[0.64rem] font-bold tracking-[0.04em] text-muted lg:grid">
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
            className="group block px-5 py-4 transition hover:bg-surface-soft/70 lg:grid lg:grid-cols-[minmax(0,2.15fr)_minmax(0,1.25fr)_0.6fr_0.85fr_0.65fr_auto] lg:items-center lg:gap-4"
          >
            <div className="min-w-0">
              <div className="flex flex-wrap items-center gap-2">
                <span className="font-mono text-[0.72rem] font-semibold text-brand-600 dark:text-brand-400">
                  {advisory.cve_id}
                </span>
                {advisory.known_exploited ? (
                  <ExploitedBadge ransomware={advisory.known_ransomware} />
                ) : null}
              </div>
              <p className="mt-1 line-clamp-2 text-[0.86rem] font-semibold leading-5 text-ink">
                {advisory.title}
              </p>
              <div className="mt-2 flex flex-wrap items-center gap-2 lg:hidden">
                <AdvisorySeverityBadge severity={advisory.severity} score={advisory.cvss_score} />
                <AdvisoryStatusBadge status={advisory.status} />
              </div>
            </div>

            <div className="mt-2 min-w-0 text-[0.76rem] leading-5 text-muted lg:mt-0">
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
            <span className="hidden text-[0.74rem] text-muted lg:block">
              {formatDay(advisory.published)}
            </span>
            <div className="mt-2 flex items-center justify-between gap-2 lg:mt-0 lg:justify-end">
              <span className="text-[0.7rem] font-medium text-muted lg:hidden">
                {formatDay(advisory.published)}
              </span>
              <ArrowUpRight className="h-4 w-4 text-muted transition group-hover:text-brand-500" />
            </div>
          </Link>
        ))}
      </div>
    </div>
  );
}
