import { useEffect, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Link, useSearchParams } from 'react-router-dom';
import { cn, formatRelative, targetHostname, titleCase } from '../lib/utils';
import { api } from '../lib/api';
import type { RunListItem, RunSearchResult, Severity } from '../lib/types';
import { Container } from '../components/ui/Container';
import { PageHero } from '../components/ui/PageHero';
import { Button, ButtonLink } from '../components/ui/Button';
import { SeverityBadge } from '../components/ui/Badge';
import { HistoryTable } from '../components/HistoryTable';
import { clearLocalRuns, readLocalRuns } from '../lib/history';
import { SearchInput } from '../components/SearchInput';
import { ReportTimeline } from '../components/account/ReportTimeline';

export function HistoryPage() {
  const [searchParams, setSearchParams] = useSearchParams();
  const [query, setQuery] = useState(() => searchParams.get('q') ?? '');
  const [limit, setLimit] = useState(10);

  // Keep the search box in sync when the URL query changes (e.g. header search).
  useEffect(() => {
    const urlQuery = searchParams.get('q') ?? '';
    setQuery((current) => (current === urlQuery ? current : urlQuery));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [searchParams]);

  function updateQuery(value: string) {
    setQuery(value);
    const next = new URLSearchParams(searchParams);
    if (value) next.set('q', value);
    else next.delete('q');
    setSearchParams(next, { replace: true });
  }

  const local = useQuery({
    queryKey: ['local-runs'],
    queryFn: async () => readLocalRuns(),
    staleTime: 0,
  });

  const searching = query.trim().length >= 2;
  const search = useQuery({
    queryKey: ['run-search', query.trim()],
    queryFn: () => api.search(query.trim(), 25),
    enabled: searching,
    staleTime: 30_000,
    retry: false,
  });

  function clearHistory() {
    if (!window.confirm('Remove assessment history from this browser? Reports remain available by link.')) {
      return;
    }
    clearLocalRuns();
    setLimit(10);
    void local.refetch();
  }

  return (
    <>
      <PageHero
        eyebrow="Recent activity"
        title="Assessment history."
        description="Track down a past report by target, finding or CVE."
      >
        <div className="flex flex-col gap-4 lg:flex-row lg:items-center lg:justify-between">
          <SearchInput
            value={query}
            onChange={updateQuery}
            placeholder="Search by target, finding or CVE (e.g. HSTS, CVE-2024)"
          />
          <div className="flex flex-wrap items-center gap-2.5">
            <ButtonLink to="/#scanner" size="md">
              New assessment
              
            </ButtonLink>
            <Button
              type="button"
              variant="secondary"
              size="md"
              onClick={() => void local.refetch()}
              disabled={local.isFetching}
            >
              
              Refresh
            </Button>
            {local.data?.length ? (
              <Button type="button" variant="ghost" size="md" onClick={clearHistory}>
                
                Clear history
              </Button>
            ) : null}
          </div>
        </div>
      </PageHero>

      <section className="py-14 sm:py-16">
        <Container>
          {searching ? (
            <SearchPanel
              query={query.trim()}
              results={search.data?.results ?? []}
              total={search.data?.total ?? 0}
              loading={search.isLoading}
              error={search.isError ? (search.error as Error).message : null}
            />
          ) : (
            <>
              {(local.data ?? []).length > 1 ? (
                <div className="mb-5 rounded-md border border-line bg-surface p-5">
                  <ReportTimeline reports={local.data ?? []} />
                </div>
              ) : null}
              <HistoryTable
                runs={(local.data ?? []).slice(0, limit)}
                loading={local.isLoading}
              />
              {(local.data ?? []).length > limit ? (
                <div className="mt-5 flex flex-col items-center gap-2">
                  <Button
                    type="button"
                    variant="secondary"
                    size="sm"
                    onClick={() => setLimit((value) => value + 10)}
                  >
                    Load older assessments
                    
                  </Button>
                  <span className="text-[0.72rem] font-medium text-muted">
                    Showing {Math.min(limit, local.data?.length ?? 0)} of {local.data?.length}
                  </span>
                </div>
              ) : null}
              <p className="mt-6 flex items-start gap-2 text-[0.78rem] leading-6 text-muted">
                
                This list is stored only in this browser. Clearing it does not delete the reports.
              </p>
            </>
          )}
        </Container>
      </section>
    </>
  );
}

function SearchPanel({
  query,
  results,
  total,
  loading,
  error,
}: {
  query: string;
  results: RunSearchResult[];
  total: number;
  loading: boolean;
  error: string | null;
}) {
  if (loading) {
    return (
      <div className="space-y-2 rounded-md border border-line bg-surface p-3 shadow-soft">
        {[0, 1, 2].map((index) => (
          <div
            key={index}
            className="h-16 animate-pulse rounded-md bg-surface-soft"
            aria-hidden="true"
          />
        ))}
        <span className="sr-only">Searching assessment reports</span>
      </div>
    );
  }

  if (error) {
    return (
      <div className="rounded-md border border-line bg-surface px-6 py-10 text-center">
        <p className="text-sm font-bold text-ink">Search is unavailable</p>
        <p className="mt-2 text-[0.82rem] leading-6 text-muted">
          Clear the search to see your recent assessments from this browser.
        </p>
      </div>
    );
  }

  if (!results.length) {
    return (
      <div className="rounded-md border border-line bg-surface px-6 py-10 text-center">
        <p className="text-sm font-bold text-ink">No reports match “{query}”</p>
        <p className="mt-2 text-[0.82rem] leading-6 text-muted">
          Try a different target, finding title or CVE.
        </p>
      </div>
    );
  }

  return (
    <>
      <div className="mb-3 flex items-baseline justify-between gap-3">
        <h2 className="text-[0.7rem] font-bold tracking-[0.08em] text-muted uppercase">
          Search results
        </h2>
        <span className="text-[0.72rem] font-medium text-muted">
          {total} report{total === 1 ? '' : 's'}
        </span>
      </div>
      <div className="overflow-hidden rounded-md border border-line bg-surface shadow-soft">
        <div className="divide-y divide-line">
          {results.map((result) => (
            <SearchResultRow key={result.run_id} result={result} />
          ))}
        </div>
      </div>
    </>
  );
}

function SearchResultRow({ result }: { result: RunSearchResult }) {
  return (
    <Link
      to={`/runs/${result.run_id}`}
      className="group block px-5 py-4 transition hover:bg-surface-soft/70"
    >
      <div className="flex flex-wrap items-center gap-x-3 gap-y-1.5">
        <p className="min-w-0 truncate text-[0.85rem] font-semibold text-ink">
          {targetHostname(result.target)}
        </p>
        {result.risk ? <SeverityBadge severity={result.risk} /> : null}
        <span className="text-[0.72rem] text-muted">
          {result.profile ? titleCase(result.profile) : 'Scan'}
        </span>
        <span className="ml-auto flex items-center gap-3 text-[0.72rem] text-muted">
          <span>{result.findings ?? 0} findings</span>
          <span>{formatRelative(result.created_at)}</span>
          
        </span>
      </div>
      {result.headline ? (
        <p className="mt-1 truncate text-[0.78rem] text-muted">{result.headline}</p>
      ) : null}
      {result.matched_findings?.length ? (
        <ul className="mt-2.5 flex flex-wrap gap-x-4 gap-y-1">
          {result.matched_findings.map((finding) => (
            <li key={finding.check_id} className="flex items-center gap-1.5 text-[0.72rem]">
              <span
                aria-hidden="true"
                className={cn('h-1.5 w-1.5 shrink-0 rounded-full', severityDot(finding.severity))}
              />
              <span className="font-medium text-muted-strong">{finding.title}</span>
              {finding.cves?.length ? (
                <span className="text-muted">{finding.cves.join(', ')}</span>
              ) : null}
            </li>
          ))}
        </ul>
      ) : null}
    </Link>
  );
}

function EmptyState({
  icon,
  title,
  body,
}: {
  icon: React.ReactNode;
  title: string;
  body: string;
}) {
  return (
    <div className="flex flex-col items-center justify-center gap-2 rounded-md border border-dashed border-line-strong bg-surface px-6 py-14 text-center">
      <span className="flex h-12 w-12 items-center justify-center rounded-full bg-surface-soft text-muted">
        {icon}
      </span>
      <p className="text-sm font-bold text-ink">{title}</p>
      <p className="max-w-sm text-[0.82rem] leading-6 text-muted">{body}</p>
    </div>
  );
}

function severityDot(severity: Severity | string) {
  switch (severity) {
    case 'critical':
      return 'bg-red-600';
    case 'high':
      return 'bg-orange-600';
    case 'medium':
      return 'bg-amber-600';
    case 'low':
      return 'bg-green-600';
    default:
      return 'bg-muted';
  }
}

export type { RunListItem };
