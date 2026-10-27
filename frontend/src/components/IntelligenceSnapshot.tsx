import { ArrowRight, Database, Stack, ShieldWarning, ShieldCheck } from '@phosphor-icons/react';
import { Link } from 'react-router-dom';
import type { AdvisoryStats } from '../lib/types';
import { cn } from '../lib/utils';

const severityBands = [
  { key: 'critical', label: 'Critical', color: 'bg-red-500' },
  { key: 'high', label: 'High', color: 'bg-orange-500' },
  { key: 'medium', label: 'Medium', color: 'bg-amber-500' },
  { key: 'low', label: 'Low', color: 'bg-sky-500' },
] as const;

function display(value: number | undefined) {
  return value === undefined ? '—' : value.toLocaleString();
}

export function IntelligenceSnapshot({
  stats,
  moduleCount,
  loading,
  error,
}: {
  stats?: AdvisoryStats;
  moduleCount?: number;
  loading: boolean;
  error: boolean;
}) {
  const counts = stats?.severity_counts ?? {};
  const scoredTotal = severityBands.reduce((total, band) => total + (counts[band.key] ?? 0), 0);
  const statusLabel = loading ? 'Syncing' : error ? 'Unavailable' : 'Live catalog';
  const statusTone = loading
    ? 'text-amber-700 bg-amber-50 ring-amber-200 dark:text-amber-300 dark:bg-amber-500/10 dark:ring-amber-500/25'
    : error
      ? 'text-red-700 bg-red-50 ring-red-200 dark:text-red-300 dark:bg-red-500/10 dark:ring-red-500/25'
      : 'text-emerald-700 bg-emerald-50 ring-emerald-200 dark:text-emerald-300 dark:bg-emerald-500/10 dark:ring-emerald-500/25';

  return (
    <div className="relative mx-auto w-full max-w-[470px] lg:ml-auto lg:mr-0">
      <div className="overflow-hidden rounded-md border border-line bg-surface shadow-card">
        <div className="flex items-center justify-between gap-4 border-b border-line px-5 py-4">
          <div className="flex items-center gap-3">
            <span className="flex h-9 w-9 items-center justify-center rounded bg-navy-900 text-white">
              <ShieldCheck className="h-4.5 w-4.5" />
            </span>
            <div className="leading-tight">
              <p className="text-sm font-bold text-ink">Intelligence</p>
              <p className="mt-0.5 text-[0.68rem] font-semibold tracking-[0.04em] text-muted">
                Advisory catalog
              </p>
            </div>
          </div>
          <span
            className={cn(
              'inline-flex items-center gap-1.5 rounded px-2.5 py-1 text-[0.66rem] font-bold tracking-[0.04em] ring-1 ring-inset',
              statusTone,
            )}
          >
            <span
              className={cn(
                'h-1.5 w-1.5 rounded-full',
                error ? 'bg-red-500' : loading ? 'bg-amber-500' : 'bg-emerald-500',
              )}
            />
            {statusLabel}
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
              className="mt-4 inline-flex items-center gap-1.5 text-[0.8rem] font-semibold text-brand-600 dark:text-brand-400"
            >
              Open intelligence
              <ArrowRight className="h-3.5 w-3.5" />
            </Link>
          </div>
        ) : (
          <>
            <div className="grid grid-cols-2 gap-px bg-line">
              <div className="bg-surface p-4">
                <div className="flex items-center gap-1.5 text-muted">
                  <Database className="h-3.5 w-3.5" />
                  <span className="text-[0.66rem] font-bold tracking-[0.04em]">
                    Advisories
                  </span>
                </div>
                <p className="mt-2 text-[1.55rem] font-bold leading-none tracking-tight text-ink">
                  {display(stats?.total)}
                </p>
                <p className="mt-1.5 text-[0.7rem] text-muted">Cross-vendor CVE records</p>
              </div>
              <div className="bg-surface p-4">
                <div className="flex items-center gap-1.5 text-muted">
                  <ShieldWarning className="h-3.5 w-3.5" />
                  <span className="text-[0.66rem] font-bold tracking-[0.04em]">
                    Known exploited
                  </span>
                </div>
                <p className="mt-2 text-[1.55rem] font-bold leading-none tracking-tight text-ink">
                  {display(stats?.known_exploited)}
                </p>
                <p className="mt-1.5 text-[0.7rem] text-muted">CISA KEV listed</p>
              </div>
              <div className="bg-surface p-4">
                <div className="flex items-center gap-1.5 text-muted">
                  <Stack className="h-3.5 w-3.5" />
                  <span className="text-[0.66rem] font-bold tracking-[0.04em]">
                    Modules
                  </span>
                </div>
                <p className="mt-2 text-[1.55rem] font-bold leading-none tracking-tight text-ink">
                  {display(moduleCount)}
                </p>
                <p className="mt-1.5 text-[0.7rem] text-muted">Bounded assessments</p>
              </div>
              <div className="bg-surface p-4">
                <div className="flex items-center gap-1.5 text-muted">
                  <ShieldCheck className="h-3.5 w-3.5" />
                  <span className="text-[0.66rem] font-bold tracking-[0.04em]">
                    Critical
                  </span>
                </div>
                <p className="mt-2 text-[1.55rem] font-bold leading-none tracking-tight text-ink">
                  {display(counts.critical)}
                </p>
                <p className="mt-1.5 text-[0.7rem] text-muted">Highest severity band</p>
              </div>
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
