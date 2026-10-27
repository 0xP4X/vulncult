import { useMemo, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Link } from 'react-router-dom';
import {
  ArrowRight,
  ArrowUpRight,
  Crosshair,
  Globe,
  MagnifyingGlass,
  Plus,
  ShieldCheck,
} from '@phosphor-icons/react';
import { api } from '../../lib/api';
import type { Severity } from '../../lib/types';
import { cn, formatRelative } from '../../lib/utils';
import { useAccount } from './AccountLayout';
import { ButtonLink } from '../../components/ui/Button';
import { RiskBadge } from '../../components/ui/Badge';
import { SeveritySplit } from './AccountCharts';
import { Card, EmptyState, PageHeader, StatCard } from '../../components/account/Cards';

const riskOptions: Array<'all' | Severity> = ['all', 'critical', 'high', 'medium', 'low', 'info'];

const inputClass =
  'h-9 w-full rounded border border-line bg-surface pl-9 pr-3 text-[0.8125rem] text-ink outline-none transition focus:border-brand-400 focus:ring-4 focus:ring-brand-500/10';

const chipClass = (active: boolean) =>
  cn(
    'rounded px-2.5 py-1.5 text-[0.8125rem] font-medium capitalize transition',
    active ? 'bg-ink text-white' : 'bg-surface-soft text-muted hover:text-ink',
  );

export function AssetsPage() {
  const { account } = useAccount();
  const [query, setQuery] = useState('');
  const [risk, setRisk] = useState<'all' | Severity>('all');
  const analytics = useQuery({
    queryKey: ['account-analytics', 30],
    queryFn: () => api.accountAnalytics(30),
    staleTime: 60_000,
  });

  const targets = analytics.data?.targets ?? [];
  const filtered = useMemo(() => {
    const needle = query.trim().toLowerCase();
    return targets.filter((target) => {
      if (risk !== 'all' && target.risk !== risk) return false;
      if (!needle) return true;
      return target.host.toLowerCase().includes(needle) || target.target.toLowerCase().includes(needle);
    });
  }, [query, risk, targets]);
  const needsAttention = targets.filter(
    (target) => target.severity_counts.critical + target.severity_counts.high > 0,
  ).length;
  const averageCoverageTargets = targets.filter((target) => target.coverage !== null);
  const coverage = averageCoverageTargets.length
    ? Math.round(
        averageCoverageTargets.reduce((total, target) => total + (target.coverage ?? 0), 0) /
          averageCoverageTargets.length,
      )
    : null;

  return (
    <div className="space-y-5">
      <PageHeader
        title="Assets"
        description="Each asset is grouped by hostname and shows the latest saved assessment. Re-testing adds a new report without losing history."
        actions={
          <ButtonLink to="/account/new" size="sm">
            <Plus className="h-3.5 w-3.5" weight="bold" />
            Add target
          </ButtonLink>
        }
      />

      <div className="grid gap-3 sm:grid-cols-3">
        <StatCard label="Assets tracked" value={targets.length} detail="Hostnames with at least one saved report" icon={Globe} />
        <StatCard label="Needs attention" value={needsAttention} detail="Assets with critical or high findings" icon={Crosshair} />
        <StatCard
          label="Average coverage"
          value={coverage === null ? '—' : `${coverage}%`}
          detail="Requested modules completed"
          icon={ShieldCheck}
        />
      </div>

      <Card>
        <div className="flex flex-col gap-3 border-b border-line p-4 sm:flex-row sm:items-center sm:justify-between">
          <label className="relative block min-w-0 flex-1 sm:max-w-sm">
            <MagnifyingGlass className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-muted" />
            <input
              value={query}
              onChange={(event) => setQuery(event.target.value)}
              placeholder="Search assets"
              aria-label="Search assets"
              className={inputClass}
            />
          </label>
          <div className="flex flex-wrap gap-1.5">
            {riskOptions.map((option) => (
              <button
                key={option}
                type="button"
                onClick={() => setRisk(option)}
                className={chipClass(risk === option)}
              >
                {option === 'all' ? 'All risk' : option}
              </button>
            ))}
          </div>
        </div>

        {analytics.isLoading ? (
          <div className="grid gap-3 p-4 md:grid-cols-2">
            {[0, 1, 2, 3].map((item) => (
              <div key={item} className="h-44 animate-pulse rounded border border-line bg-surface-soft" />
            ))}
          </div>
        ) : filtered.length ? (
          <div className="grid gap-3 p-4 md:grid-cols-2">
            {filtered.map((target) => (
              <article
                key={target.host}
                className="flex flex-col rounded border border-line bg-surface p-4 transition hover:border-brand-200"
              >
                <div className="flex items-start justify-between gap-3">
                  <div className="flex min-w-0 items-center gap-2.5">
                    <span className="flex h-8 w-8 shrink-0 items-center justify-center rounded bg-surface-soft text-[0.8125rem] font-semibold text-muted">
                      {target.host.charAt(0).toUpperCase()}
                    </span>
                    <div className="min-w-0">
                      <Link
                        to={`/runs/${target.run_id}`}
                        className="block truncate text-[0.8125rem] font-medium text-ink hover:text-brand-600"
                      >
                        {target.host}
                      </Link>
                      <p className="mt-0.5 truncate text-[0.8125rem] text-muted">{target.target}</p>
                    </div>
                  </div>
                  <RiskBadge risk={target.risk} className="shrink-0 px-2 py-1 text-[0.6875rem]" />
                </div>

                <div className="mt-4 grid grid-cols-3 gap-2 rounded border border-line bg-surface-soft/40 p-3">
                  <div>
                    <p className="text-[0.75rem] text-muted">Findings</p>
                    <p className="mt-0.5 text-[0.9375rem] font-semibold text-ink">{target.findings}</p>
                  </div>
                  <div>
                    <p className="text-[0.75rem] text-muted">Scans</p>
                    <p className="mt-0.5 text-[0.9375rem] font-semibold text-ink">{target.scans}</p>
                  </div>
                  <div>
                    <p className="text-[0.75rem] text-muted">Coverage</p>
                    <p className="mt-0.5 text-[0.9375rem] font-semibold text-ink">
                      {target.coverage === null ? '—' : `${target.coverage}%`}
                    </p>
                  </div>
                </div>

                <div className="mt-3">
                  <SeveritySplit counts={target.severity_counts} compact />
                  <div className="mt-2 flex items-center justify-between gap-2 text-[0.8125rem] text-muted">
                    <span>
                      {target.module_count} modules · {target.profile} profile
                    </span>
                    <span>{formatRelative(target.last_scan)}</span>
                  </div>
                </div>

                <div className="mt-4 flex items-center justify-between gap-2 border-t border-line pt-3">
                  <Link
                    to={`/runs/${target.run_id}`}
                    className="inline-flex items-center gap-1.5 text-[0.8125rem] font-medium text-brand-600 dark:text-brand-400"
                  >
                    Latest report
                    <ArrowUpRight className="h-3.5 w-3.5" />
                  </Link>
                  <ButtonLink
                    to={`/account/new?target=${encodeURIComponent(target.target)}`}
                    variant="secondary"
                    size="sm"
                    className="h-8 text-[0.8125rem]"
                  >
                    Re-test
                    <ArrowRight className="h-3 w-3" />
                  </ButtonLink>
                </div>
              </article>
            ))}
          </div>
        ) : targets.length ? (
          <EmptyState
            icon={Globe}
            title="No assets match those filters"
            body="Try a different hostname or risk level."
          />
        ) : (
          <EmptyState
            icon={Globe}
            title="No assets yet"
            body="Run an assessment while signed in to start tracking targets here."
          >
            <ButtonLink to="/account/new" size="sm">
              <Plus className="h-3.5 w-3.5" weight="bold" />
              Add your first target
            </ButtonLink>
          </EmptyState>
        )}
      </Card>
    </div>
  );
}
