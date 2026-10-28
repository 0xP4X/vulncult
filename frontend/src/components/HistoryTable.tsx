import { Link } from 'react-router-dom';
import { ArrowUpRight, Clock } from '@phosphor-icons/react';
import type { RunListItem } from '../lib/types';
import { RiskBadge } from './ui/Badge';
import { formatDate, formatRelative } from '../lib/utils';

const profileLabels: Record<string, string> = {
  full: 'Full scan',
  web: 'Web application',
  infrastructure: 'Infrastructure',
  php: 'PHP runtime',
};

export function HistoryTable({
  runs,
  loading,
}: {
  runs: RunListItem[];
  loading: boolean;
}) {
  if (loading) {
    return (
      <div className="space-y-2 rounded-md border border-line bg-surface p-3 shadow-soft">
        {[0, 1, 2].map((index) => (
          <div
            key={index}
            className="h-14 animate-pulse rounded-md bg-surface-soft"
            aria-hidden="true"
          />
        ))}
        <span className="sr-only">Loading scan history</span>
      </div>
    );
  }

  if (!runs.length) {
    return (
      <div className="flex flex-col items-center justify-center gap-2 rounded-md border border-dashed border-line-strong bg-surface px-6 py-14 text-center">
        <span className="flex h-12 w-12 items-center justify-center rounded-full bg-surface-soft text-muted">
          <Clock className="h-5 w-5" />
        </span>
        <p className="text-sm font-bold text-ink">No assessments recorded</p>
        <p className="max-w-sm text-[0.82rem] leading-6 text-muted">
          Assessments started in this browser will appear here. Opening a report link from
          another browser does not add it to this list.
        </p>
      </div>
    );
  }

  return (
    <div className="overflow-hidden rounded-md border border-line bg-surface shadow-soft">
      <div className="hidden grid-cols-[minmax(0,1.7fr)_1fr_0.6fr_0.7fr_1fr_auto] gap-4 border-b border-line bg-surface-soft/60 px-5 py-3 text-[0.64rem] font-bold tracking-[0.04em] text-muted md:grid">
        <span>Target</span>
        <span>Profile</span>
        <span>Findings</span>
        <span>Risk</span>
        <span>Date</span>
        <span className="w-5" />
      </div>
      <div className="divide-y divide-line">
        {runs.map((run) => (
          <Link
            key={run.id}
            to={`/runs/${run.id}`}
            className="group grid gap-2 px-5 py-4 transition hover:bg-surface-soft/70 md:grid-cols-[minmax(0,1.7fr)_1fr_0.6fr_0.7fr_1fr_auto] md:items-center md:gap-4"
          >
            <div className="min-w-0">
              <p className="truncate text-[0.85rem] font-semibold text-ink">{run.target}</p>
              <p className="mt-0.5 text-[0.7rem] text-muted md:hidden">
                {formatDate(run.created_at)}
              </p>
            </div>
            <span className="hidden text-[0.78rem] font-medium text-muted md:block">
              {run.profile ? profileLabels[run.profile] ?? run.profile : 'Scan'}
            </span>
            <span className="hidden text-[0.78rem] font-semibold text-muted-strong md:block">
              {run.findings ?? '—'}
              {typeof run.indicators === 'number' && run.indicators > 0 ? (
                <span className="ml-1 text-[0.68rem] font-medium text-amber-600">
                  +{run.indicators}
                </span>
              ) : null}
            </span>
            <span className="hidden md:block">
              {run.risk ? <RiskBadge risk={run.risk} /> : null}
            </span>
            <span className="hidden text-[0.75rem] text-muted md:block" title={formatDate(run.created_at)}>
              {formatRelative(run.created_at)}
            </span>
            <div className="flex items-center gap-2 md:justify-end">
              <span className="md:hidden">
                {run.risk ? <RiskBadge risk={run.risk} /> : null}
              </span>
              <ArrowUpRight className="h-4 w-4 text-muted transition group-hover:text-brand-500" />
            </div>
          </Link>
        ))}
      </div>
    </div>
  );
}
