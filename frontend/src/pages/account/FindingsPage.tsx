import { useMemo, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Link } from 'react-router-dom';
import {
  ArrowRight,
  ArrowUpRight,
  Bug,
  CheckCircle,
  Funnel,
  MagnifyingGlass,
  ShieldCheck,
  WarningCircle,
} from '@phosphor-icons/react';
import { api } from '../../lib/api';
import type { Severity } from '../../lib/types';
import { cn, formatRelative } from '../../lib/utils';
import { useAccount } from './AccountLayout';
import { ButtonLink } from '../../components/ui/Button';
import { SeverityBadge } from '../../components/ui/Badge';
import { Card, CardHeader, EmptyState, LockedNotice, PageHeader } from '../../components/account/Cards';

const severityOrder: Severity[] = ['critical', 'high', 'medium', 'low', 'info'];
const filterOptions: Array<'all' | Severity> = ['all', 'critical', 'high', 'medium', 'low', 'info'];

const selectClass =
  'h-9 max-w-[190px] rounded border border-line bg-surface px-2.5 text-[0.8125rem] font-medium text-ink outline-none transition focus:border-brand-400 focus:ring-4 focus:ring-brand-500/10';

export function FindingsPage() {
  const { account } = useAccount();
  const [query, setQuery] = useState('');
  const [severity, setSeverity] = useState<'all' | Severity>('all');
  const [module, setModule] = useState('all');
  const [selectedId, setSelectedId] = useState('');
  const analytics = useQuery({
    queryKey: ['account-analytics', 30],
    queryFn: () => api.accountAnalytics(30),
    staleTime: 60_000,
  });

  const findings = analytics.data?.findings ?? [];
  const modules = useMemo(
    () => Array.from(new Map(findings.map((finding) => [finding.module, finding.module_name])).entries()),
    [findings],
  );
  const filtered = useMemo(() => {
    const needle = query.trim().toLowerCase();
    return findings.filter((finding) => {
      if (severity !== 'all' && finding.severity !== severity) return false;
      if (module !== 'all' && finding.module !== module) return false;
      if (!needle) return true;
      return (
        finding.title.toLowerCase().includes(needle) ||
        finding.summary.toLowerCase().includes(needle) ||
        finding.module_name.toLowerCase().includes(needle) ||
        finding.assets.some((asset) => asset.toLowerCase().includes(needle))
      );
    });
  }, [findings, module, query, severity]);
  const selected = filtered.find((finding) => finding.check_id === selectedId) ?? filtered[0];
  const counts = useMemo(() => {
    const result: Record<string, number> = { all: findings.length };
    for (const finding of findings) result[finding.severity] = (result[finding.severity] ?? 0) + 1;
    return result;
  }, [findings]);

  return (
    <div className="space-y-5">
      <PageHeader
        title="Findings"
        description="Active findings from the latest scan of each target, grouped by check ID to prioritize fixes."
        actions={
          <ButtonLink to="/account/new" size="sm">
            Re-test a target
            <ArrowRight className="h-3.5 w-3.5" />
          </ButtonLink>
        }
      />

      {analytics.data?.preview ? (
        <LockedNotice
          title="Preview findings only"
          body="Free reports expose one finding and no remediation detail. Upgrade to see every finding, affected asset and recommendation."
        >
          <ButtonLink to="/checkout/business" size="sm">
            Unlock full findings
          </ButtonLink>
        </LockedNotice>
      ) : null}

      <Card>
        <div className="flex flex-col gap-3 border-b border-line p-4 lg:flex-row lg:items-center lg:justify-between">
          <label className="relative block min-w-0 flex-1 lg:max-w-xs">
            <MagnifyingGlass className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-muted" />
            <input
              value={query}
              onChange={(event) => setQuery(event.target.value)}
              placeholder="Search findings or assets"
              aria-label="Search findings"
              className="h-9 w-full rounded border border-line bg-surface pl-9 pr-3 text-[0.8125rem] text-ink outline-none transition focus:border-brand-400 focus:ring-4 focus:ring-brand-500/10"
            />
          </label>
          <div className="flex flex-wrap items-center gap-1.5">
            {filterOptions.map((option) => (
              <button
                key={option}
                type="button"
                onClick={() => setSeverity(option)}
                className={cn(
                  'rounded px-2.5 py-1.5 text-[0.8125rem] font-medium capitalize transition',
                  severity === option
                    ? 'bg-ink text-white'
                    : 'bg-surface-soft text-muted hover:text-ink',
                )}
              >
                {option === 'all' ? 'All' : option}
                <span
                  className={cn(
                    'ml-1.5 tabular-nums',
                    severity === option ? 'text-white/70' : 'text-muted/80',
                  )}
                >
                  {counts[option] ?? 0}
                </span>
              </button>
            ))}
          </div>
          <label className="flex items-center gap-2 text-[0.8125rem] text-muted">
            <Funnel className="h-3.5 w-3.5" />
            <select
              value={module}
              onChange={(event) => setModule(event.target.value)}
              aria-label="Filter by module"
              className={selectClass}
            >
              <option value="all">All modules</option>
              {modules.map(([value, label]) => (
                <option key={value} value={value}>
                  {label}
                </option>
              ))}
            </select>
          </label>
        </div>

        {analytics.isLoading ? (
          <div className="space-y-2 p-4">
            {[0, 1, 2, 3].map((item) => (
              <div key={item} className="h-12 animate-pulse rounded bg-surface-soft" />
            ))}
          </div>
        ) : filtered.length ? (
          <div className="grid xl:grid-cols-[minmax(0,1.25fr)_minmax(300px,0.75fr)]">
            <div className="divide-y divide-line xl:border-r xl:border-line">
              {filtered.slice(0, 40).map((finding) => {
                const active = selected?.check_id === finding.check_id;
                return (
                  <button
                    key={finding.check_id}
                    type="button"
                    onClick={() => setSelectedId(finding.check_id)}
                    className={cn(
                      'flex w-full items-start gap-3 px-4 py-3 text-left transition',
                      active ? 'bg-brand-50/60 dark:bg-white/[0.04]' : 'hover:bg-surface-soft/40',
                    )}
                  >
                    <SeverityBadge severity={finding.severity} className="mt-0.5 shrink-0 px-2 py-0.5 text-[0.6875rem]" />
                    <div className="min-w-0 flex-1">
                      <p className="truncate text-[0.8125rem] font-medium text-ink">{finding.title}</p>
                      <p className="mt-0.5 truncate text-[0.8125rem] text-muted">
                        {finding.module_name} · {finding.asset_count} asset{finding.asset_count === 1 ? '' : 's'} ·{' '}
                        {formatRelative(finding.last_seen)}
                      </p>
                    </div>
                    <ArrowRight className={cn('mt-0.5 h-3.5 w-3.5 shrink-0', active ? 'text-brand-500' : 'text-muted')} />
                  </button>
                );
              })}
            </div>

            {selected ? (
              <aside className="min-w-0 p-5 xl:sticky xl:top-24 xl:self-start">
                <div className="flex items-center gap-2">
                  <SeverityBadge severity={selected.severity} />
                  <span className="rounded bg-surface-soft px-2 py-0.5 text-[0.75rem] font-medium text-muted">
                    {selected.status}
                  </span>
                </div>
                <h2 className="mt-3 font-display text-[1.125rem] font-semibold leading-6 tracking-tight text-ink">
                  {selected.title}
                </h2>
                <p className="mt-1 text-[0.8125rem] text-muted">{selected.module_name}</p>

                <div className="mt-4 rounded border border-line p-3.5">
                  <p className="text-[0.75rem] font-semibold text-ink">Affected assets</p>
                  <div className="mt-2 flex flex-wrap gap-1.5">
                    {selected.assets.map((asset) => (
                      <span
                        key={asset}
                        className="rounded border border-line bg-surface-soft/60 px-2 py-0.5 font-mono text-[0.75rem] text-muted"
                      >
                        {asset}
                      </span>
                    ))}
                  </div>
                </div>

                <div className="mt-4">
                  <p className="text-[0.75rem] font-semibold text-ink">Summary</p>
                  <p className="mt-1.5 text-[0.8125rem] leading-6 text-muted">
                    {selected.summary || 'No summary available.'}
                  </p>
                </div>

                <div className="mt-4">
                  <p className="text-[0.75rem] font-semibold text-ink">Remediation</p>
                  {selected.recommendation ? (
                    <p className="mt-1.5 text-[0.8125rem] leading-6 text-muted">{selected.recommendation}</p>
                  ) : (
                    <div className="mt-1.5 rounded border border-amber-200 bg-amber-50/60 p-3.5 dark:border-amber-500/25 dark:bg-amber-500/[0.07]">
                      <p className="flex items-center gap-1.5 text-[0.8125rem] font-semibold text-amber-900 dark:text-amber-200">
                        <WarningCircle className="h-3.5 w-3.5" weight="fill" />
                        Remediation is locked
                      </p>
                      <p className="mt-1 text-[0.8125rem] leading-5 text-amber-800 dark:text-amber-300">
                        Upgrade to Business to see recommended changes, evidence and verification steps.
                      </p>
                    </div>
                  )}
                </div>

                <div className="mt-5 flex flex-col gap-2">
                  <ButtonLink to={`/runs/${selected.run_id}`} size="sm">
                    Open source report
                    <ArrowUpRight className="h-3.5 w-3.5" />
                  </ButtonLink>
                  {analytics.data?.preview ? (
                    <ButtonLink to="/checkout/business" variant="secondary" size="sm">
                      Unlock all findings
                    </ButtonLink>
                  ) : null}
                </div>
              </aside>
            ) : null}
          </div>
        ) : findings.length ? (
          <EmptyState
            icon={Funnel}
            title="No findings match those filters"
            body="Clear the search or choose a different severity or module."
          />
        ) : (
          <EmptyState
            icon={analytics.data?.summary.reports_total ? Bug : ShieldCheck}
            tone={analytics.data?.summary.reports_total ? 'default' : 'success'}
            title={analytics.data?.summary.reports_total ? 'No active findings' : 'No findings yet'}
            body={
              analytics.data?.summary.reports_total
                ? 'The latest scan of each target has no fail or warning findings.'
                : 'Run an assessment to collect findings across your targets.'
            }
          >
            <ButtonLink to="/account/new" size="sm">
              Run an assessment
            </ButtonLink>
          </EmptyState>
        )}
      </Card>

      <p className="flex items-center gap-2 text-[0.8125rem] text-muted">
        <ShieldCheck className="h-3.5 w-3.5 text-emerald-500" />
        Grouped by check ID across the latest result per target. Historical reports remain available in
        Reports.
      </p>
    </div>
  );
}
