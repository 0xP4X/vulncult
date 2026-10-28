import {
  ArrowRight,
  Broadcast,
  Database,
  Siren,
  SquaresFour,
  WarningOctagon,
} from '@phosphor-icons/react';
import { Link } from 'react-router-dom';
import type { AdvisoryStats } from '../lib/types';
import { cn } from '../lib/utils';
import { Logo } from './ui/Logo';

const severityBands = [
  { key: 'critical', label: 'Critical', color: 'bg-red-600' },
  { key: 'high', label: 'High', color: 'bg-orange-600' },
  { key: 'medium', label: 'Medium', color: 'bg-amber-600' },
  { key: 'low', label: 'Low', color: 'bg-green-600' },
] as const;

const statCards = [
  {
    key: 'total',
    label: 'Advisories',
    caption: 'Cross-vendor CVE records',
    icon: Database,
  },
  {
    key: 'known_exploited',
    label: 'Known exploited',
    caption: 'CISA KEV listed',
    icon: Siren,
  },
  {
    key: 'modules',
    label: 'Modules',
    caption: 'Bounded assessments',
    icon: SquaresFour,
  },
  {
    key: 'critical',
    label: 'Critical',
    caption: 'Highest severity band',
    icon: WarningOctagon,
  },
] as const;

function display(value: number | undefined) {
  return value === undefined ? '—' : value.toLocaleString();
}

export function IntelligenceSnapshot({
  stats,
  moduleCount,
  error,
}: {
  stats?: AdvisoryStats;
  moduleCount?: number;
  error: boolean;
}) {
  const counts = stats?.severity_counts ?? {};
  const scoredTotal = severityBands.reduce((total, band) => total + (counts[band.key] ?? 0), 0);

  return (
    <div className="relative mx-auto w-full max-w-[470px] lg:ml-auto lg:mr-0">
      <div className="overflow-hidden rounded-md border border-line bg-surface shadow-card">
        <div className="flex items-center justify-between gap-4 border-b border-line px-5 py-4">
          <div className="flex items-center gap-3">
            <span className="flex h-9 w-9 shrink-0 items-center justify-center rounded bg-brand-50 text-brand-700 ring-1 ring-inset ring-brand-200 dark:bg-brand-500/15 dark:text-brand-300 dark:ring-brand-500/30">
              <Broadcast className="h-4.5 w-4.5" />
            </span>
            <div className="leading-tight">
              <p className="text-sm font-bold text-ink">Intelligence</p>
              <p className="mt-0.5 text-[0.68rem] font-semibold tracking-[0.04em] text-muted">
                Advisory catalog
              </p>
            </div>
          </div>
          <span className="inline-flex shrink-0 items-center">
            <Logo tone="auto" className="h-5 w-auto" />
          </span>
        </div>

        {error ? (
          <div className="px-5 py-10 text-center">
            <p className="text-sm font-semibold text-ink">The catalog is temporarily unavailable.</p>
            <p className="mt-1.5 text-[0.8rem] leading-6 text-muted">
              The scanner remains available. Try the intelligence page again shortly.
            </p>
            <Link
              to="/intelligence"
              className="mt-4 inline-flex items-center gap-1.5 text-[0.8rem] font-semibold text-brand-600 dark:text-brand-400 dark:hover:text-brand-300"
            >
              Open intelligence
              <ArrowRight className="h-3.5 w-3.5" />
            </Link>
          </div>
        ) : (
          <>
            <div className="grid grid-cols-2 gap-px bg-line">
              {statCards.map((card) => {
                const value =
                  card.key === 'modules'
                    ? moduleCount
                    : card.key === 'critical'
                      ? counts.critical
                      : card.key === 'total'
                        ? stats?.total
                        : stats?.known_exploited;
                return (
                  <div key={card.key} className="bg-surface p-4">
                    <div className="flex items-center gap-1.5 text-muted">
                      <card.icon className="h-3.5 w-3.5" />
                      <span className="text-[0.66rem] font-bold tracking-[0.04em]">
                        {card.label}
                      </span>
                    </div>
                    <p className="mt-2 text-[1.55rem] font-bold leading-none tracking-tight text-ink">
                      {display(value)}
                    </p>
                    <p className="mt-1.5 text-[0.7rem] text-muted">{card.caption}</p>
                  </div>
                );
              })}
            </div>

            <div className="border-b border-line px-5 py-4">
              <div className="flex items-center justify-between gap-3">
                <p className="text-[0.68rem] font-bold tracking-[0.04em] text-muted">
                  Severity mix
                </p>
                <span className="text-[0.68rem] font-medium text-muted">
                  {scoredTotal.toLocaleString()} scored
                </span>
              </div>
              <div className="mt-2.5 flex h-2 overflow-hidden rounded bg-surface-soft">
                {severityBands.map((band) => {
                  const count = counts[band.key] ?? 0;
                  const width = scoredTotal ? (count / scoredTotal) * 100 : 0;
                  return width > 0 ? (
                    <span
                      key={band.key}
                      className={band.color}
                      style={{ width: `${width}%` }}
                      title={`${band.label}: ${count}`}
                    />
                  ) : null;
                })}
              </div>
              <div className="mt-2.5 grid grid-cols-4 gap-2">
                {severityBands.map((band) => (
                  <div key={band.key} className="flex items-center gap-1.5">
                    <span className={cn('h-1.5 w-1.5 rounded-full', band.color)} />
                    <span className="truncate text-[0.66rem] font-medium text-muted">
                      {band.label}
                    </span>
                    <span className="ml-auto text-[0.66rem] font-semibold tabular-nums text-ink">
                      {counts[band.key] ?? 0}
                    </span>
                  </div>
                ))}
              </div>
            </div>

            <div className="border-b border-line px-5 py-3 text-[0.7rem] leading-5 text-muted">
              {stats?.with_checks ? (
                <>
                  <span className="font-semibold text-ink">{display(stats.with_checks)}</span>{' '}
                  with automated detection checks. Catalog breadth is not scan coverage.
                </>
              ) : (
                <>
                  <span className="font-semibold text-ink">Detection checks in preview</span> —
                  scan coverage starts with your first authorized run.
                </>
              )}
            </div>

            <div className="flex items-center justify-between gap-4 px-5 py-3">
              <span className="text-[0.68rem] font-semibold tracking-[0.04em] text-muted">
                {moduleCount === undefined ? 'Loading modules' : `${moduleCount} assessment modules`}
              </span>
              <Link
                to="/intelligence"
                className="inline-flex items-center gap-1.5 text-[0.72rem] font-semibold text-brand-600 hover:text-brand-700 dark:text-brand-400 dark:hover:text-brand-300"
              >
                Browse catalog
                <ArrowRight className="h-3.5 w-3.5" />
              </Link>
            </div>
          </>
        )}
      </div>
    </div>
  );
}