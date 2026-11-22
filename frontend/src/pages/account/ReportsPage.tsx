import { useMemo, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  ArrowLeft,
  ArrowRight,
  ArrowsDownUp,
  Files,
  MagnifyingGlass,
  Plus,
} from '@phosphor-icons/react';
import type { Severity } from '../../lib/types';
import { useAccount } from './AccountLayout';
import { ButtonLink } from '../../components/ui/Button';
import { RiskBadge } from '../../components/ui/Badge';
import { Breadcrumb } from '../../components/ui/Breadcrumb';
import { Card, EmptyState, LockedNotice, PageHeader } from '../../components/account/Cards';
import { Container } from '../../components/ui/Container';
import { formatDate, targetHostname } from '../../lib/utils';

const profileLabels: Record<string, string> = {
  free: 'Free check',
  full: 'Full assessment',
  web: 'Web application',
  infrastructure: 'Infrastructure',
  php: 'PHP runtime',
};

const riskOptions: Array<'all' | Severity> = ['all', 'critical', 'high', 'medium', 'low', 'info'];
const riskRank: Record<Severity, number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
const pageSize = 15;

type SortKey = 'date' | 'risk' | 'findings';

const selectClass =
  'h-9 rounded border border-line bg-surface px-2.5 text-[0.8125rem] font-medium text-ink outline-none transition focus:border-brand-400 focus:ring-4 focus:ring-brand-500/10';

export function AccountReportsPage() {
  const { account } = useAccount();

  // Guard: account data might not be ready yet
  if (!account || !account.user) {
    return (
      <section className="py-6 sm:py-8">
        <Container>
          <div className="flex h-64 items-center justify-center rounded border border-line bg-surface">
            <span className="h-5 w-5 animate-spin rounded-full border-2 border-brand-500 border-t-transparent" />
          </div>
        </Container>
      </section>
    );
  }

  const [query, setQuery] = useState('');
  const [risk, setRisk] = useState<'all' | Severity>('all');
  const [profile, setProfile] = useState('all');
  const [sort, setSort] = useState<SortKey>('date');
  const [ascending, setAscending] = useState(false);
  const [page, setPage] = useState(1);
  const fullAccess = account.entitlements.full_report;
  const profiles = Array.from(
    new Set(account.reports.map((report) => report.profile).filter(Boolean)),
  ) as string[];

  const reports = useMemo(() => {
    const needle = query.trim().toLowerCase();
    const filtered = account.reports.filter((report) => {
      if (risk !== 'all' && report.risk !== risk) return false;
      if (profile !== 'all' && report.profile !== profile) return false;
      if (!needle) return true;
      return (
        report.target.toLowerCase().includes(needle) ||
        (report.headline ?? '').toLowerCase().includes(needle) ||
        report.id.toLowerCase().includes(needle)
      );
    });
    return filtered.sort((left, right) => {
      let difference = 0;
      if (sort === 'risk') difference = riskRank[left.risk ?? 'info'] - riskRank[right.risk ?? 'info'];
      else if (sort === 'findings') difference = (left.findings ?? 0) - (right.findings ?? 0);
      else difference = new Date(left.created_at).getTime() - new Date(right.created_at).getTime();
      return ascending ? difference : -difference;
    });
  }, [account.reports, ascending, profile, query, risk, sort]);

  const totalPages = Math.max(1, Math.ceil(reports.length / pageSize));
  const currentPage = Math.min(page, totalPages);
  const visible = reports.slice((currentPage - 1) * pageSize, currentPage * pageSize);

  function changeSort(next: SortKey) {
    if (sort === next) setAscending((value) => !value);
    else {
      setSort(next);
      setAscending(next === 'date' ? false : true);
    }
    setPage(1);
  }

  return (
    <div className="space-y-5">
      <Breadcrumb
        items={[
          { label: 'Reports', current: true },
        ]}
      />
      <PageHeader
        title="Reports"
        description={`${account.reports_total.toLocaleString()} saved assessment${
          account.reports_total === 1 ? '' : 's'
        }. Free accounts keep previews; Business keeps the full evidence set.`}
        actions={
          <ButtonLink to="/account/new" size="sm">
            <Plus className="h-3.5 w-3.5" weight="bold" />
            New assessment
          </ButtonLink>
        }
      />

      {!fullAccess ? (
        <LockedNotice
          title="Free previews only"
          body="Saved reports expose one finding and three checks. Business unlocks every finding, evidence and export."
        >
          <ButtonLink to="/checkout/business" size="sm">
            Unlock full reports
          </ButtonLink>
        </LockedNotice>
      ) : null}

      <Card>
        <div className="flex flex-col gap-3 border-b border-line p-4">
          <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
            <label className="relative block min-w-0 flex-1 sm:max-w-sm">
              <MagnifyingGlass className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-muted" />
              <input
                value={query}
                onChange={(event) => {
                  setQuery(event.target.value);
                  setPage(1);
                }}
                placeholder="Search target, headline or report ID"
                aria-label="Search reports"
                className="h-9 w-full rounded border border-line bg-surface pl-9 pr-3 text-[0.8125rem] text-ink outline-none transition focus:border-brand-400 focus:ring-4 focus:ring-brand-500/10"
              />
            </label>
            <div className="flex flex-wrap items-center gap-2">
              <select
                value={profile}
                onChange={(event) => {
                  setProfile(event.target.value);
                  setPage(1);
                }}
                aria-label="Filter by profile"
                className={selectClass}
              >
                <option value="all">All profiles</option>
                {profiles.map((value) => (
                  <option key={value} value={value}>
                    {profileLabels[value] ?? value}
                  </option>
                ))}
              </select>
              <select
                value={risk}
                onChange={(event) => {
                  setRisk(event.target.value as 'all' | Severity);
                  setPage(1);
                }}
                aria-label="Filter by risk"
                className={selectClass}
              >
                {riskOptions.map((option) => (
                  <option key={option} value={option}>
                    {option === 'all' ? 'All risk' : option.charAt(0).toUpperCase() + option.slice(1)}
                  </option>
                ))}
              </select>
              <button
                type="button"
                onClick={() => changeSort(sort)}
                className="inline-flex h-9 items-center gap-1.5 rounded border border-line bg-surface px-2.5 text-[0.8125rem] font-medium text-muted transition hover:text-ink"
              >
                <ArrowsDownUp className="h-3.5 w-3.5" />
                {ascending ? 'Ascending' : 'Descending'}
              </button>
            </div>
          </div>
          {account.reports_total > account.reports.length ? (
            <p className="text-[0.8125rem] text-muted">
              Showing the latest {account.reports.length} of{' '}
              {account.reports_total.toLocaleString()} reports.
            </p>
          ) : null}
        </div>

        {visible.length ? (
          <>
            <div className="hidden overflow-x-auto md:block">
              <table className="w-full border-collapse text-left">
                <caption className="sr-only">Saved assessment reports</caption>
                <thead className="border-b border-line bg-surface-soft/60">
                  <tr>
                    <th scope="col" className="px-5 py-2.5 text-[0.75rem] font-semibold text-muted">Target</th>
                    <th scope="col" className="px-3 py-2.5 text-[0.75rem] font-semibold text-muted">
                      <button type="button" onClick={() => changeSort('date')} className="inline-flex items-center gap-1 hover:text-ink">
                        Date <ArrowsDownUp className="h-3 w-3" />
                      </button>
                    </th>
                    <th scope="col" className="px-3 py-2.5 text-[0.75rem] font-semibold text-muted">Profile</th>
                    <th scope="col" className="px-3 py-2.5 text-[0.75rem] font-semibold text-muted">
                      <button type="button" onClick={() => changeSort('risk')} className="inline-flex items-center gap-1 hover:text-ink">
                        Risk <ArrowsDownUp className="h-3 w-3" />
                      </button>
                    </th>
                    <th scope="col" className="px-3 py-2.5 text-right text-[0.75rem] font-semibold text-muted">
                      <button type="button" onClick={() => changeSort('findings')} className="inline-flex items-center gap-1 hover:text-ink">
                        Findings <ArrowsDownUp className="h-3 w-3" />
                      </button>
                    </th>
                    <th scope="col" className="px-5 py-2.5 text-right text-[0.75rem] font-semibold text-muted">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-line">
                  {visible.map((report) => (
                    <tr key={report.id} className="transition hover:bg-surface-soft/40">
                      <td className="max-w-[300px] px-5 py-3">
                        <Link
                          to={`/runs/${report.id}`}
                          className="block truncate text-[0.8125rem] font-medium text-ink hover:text-brand-600"
                        >
                          {targetHostname(report.target)}
                        </Link>
                        <p className="mt-0.5 truncate font-mono text-[0.75rem] text-muted">{report.id}</p>
                      </td>
                      <td className="whitespace-nowrap px-3 py-3 text-[0.8125rem] text-muted">
                        {formatDate(report.created_at)}
                      </td>
                      <td className="whitespace-nowrap px-3 py-3 text-[0.8125rem] text-muted">
                        {profileLabels[report.profile ?? ''] ?? report.profile ?? 'Assessment'}
                      </td>
                      <td className="px-3 py-3">
                        {report.risk ? (
                          <RiskBadge risk={report.risk} className="px-2 py-1 text-[0.6875rem]" />
                        ) : (
                          <span className="text-[0.8125rem] text-muted">—</span>
                        )}
                      </td>
                      <td className="px-3 py-3 text-right text-[0.8125rem] font-semibold text-ink">
                        {report.findings ?? 0}
                      </td>
                      <td className="px-5 py-3 text-right">
                        <Link
                          to={`/account/new?target=${encodeURIComponent(report.target)}`}
                          className="inline-flex items-center gap-1 text-[0.8125rem] font-medium text-brand-600 dark:text-brand-400"
                        >
                          Re-test
                          <ArrowRight className="h-3 w-3" />
                        </Link>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            <div className="divide-y divide-line md:hidden">
              {visible.map((report) => (
                <div key={report.id} className="p-4">
                  <Link to={`/runs/${report.id}`} className="block">
                    <div className="flex items-start justify-between gap-3">
                      <div className="min-w-0">
                        <p className="truncate text-[0.875rem] font-medium text-ink">
                          {targetHostname(report.target)}
                        </p>
                        <p className="mt-1 text-[0.8125rem] text-muted">
                          {formatDate(report.created_at)} · {report.findings ?? 0} findings
                        </p>
                      </div>
                      {report.risk ? (
                        <RiskBadge risk={report.risk} className="px-2 py-1 text-[0.6875rem]" />
                      ) : null}
                    </div>
                  </Link>
                  <div className="mt-2 flex items-center justify-between gap-3 text-[0.8125rem] text-muted">
                    <span>{profileLabels[report.profile ?? ''] ?? 'Assessment'}</span>
                    <Link
                      to={`/account/new?target=${encodeURIComponent(report.target)}`}
                      className="inline-flex items-center gap-1 font-medium text-brand-600 dark:text-brand-400"
                    >
                      Re-test
                      <ArrowRight className="h-3 w-3" />
                    </Link>
                  </div>
                </div>
              ))}
            </div>

            <div className="flex flex-wrap items-center justify-between gap-3 border-t border-line px-4 py-3">
              <p className="text-[0.8125rem] text-muted">
                {reports.length.toLocaleString()} matching report
                {reports.length === 1 ? '' : 's'} · Page {currentPage} of {totalPages}
              </p>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  disabled={currentPage <= 1}
                  onClick={() => setPage((value) => Math.max(1, value - 1))}
                  className="inline-flex h-8 items-center gap-1 rounded border border-line bg-surface px-2.5 text-[0.8125rem] font-medium text-muted transition hover:text-ink disabled:opacity-40 disabled:hover:text-muted"
                >
                  <ArrowLeft className="h-3 w-3" />
                  Previous
                </button>
                <button
                  type="button"
                  disabled={currentPage >= totalPages}
                  onClick={() => setPage((value) => Math.min(totalPages, value + 1))}
                  className="inline-flex h-8 items-center gap-1 rounded border border-line bg-surface px-2.5 text-[0.8125rem] font-medium text-muted transition hover:text-ink disabled:opacity-40 disabled:hover:text-muted"
                >
                  Next
                  <ArrowRight className="h-3 w-3" />
                </button>
              </div>
            </div>
          </>
        ) : (
          <EmptyState
            icon={Files}
            title={account.reports_total ? 'No reports match those filters' : 'No saved reports yet'}
            body={
              account.reports_total
                ? 'Try a different search, risk level or profile.'
                : 'Run an assessment while signed in to keep it here.'
            }
          >
            {!account.reports_total ? (
              <ButtonLink to="/account/new" size="sm">
                Run an assessment
              </ButtonLink>
            ) : null}
          </EmptyState>
        )}
      </Card>
    </div>
  );
}
