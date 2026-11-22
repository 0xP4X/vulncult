import { useMemo, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Link } from 'react-router-dom';
import {
  ArrowRight,
  ArrowUpRight,
  Crosshair,
  Globe,
  MagnifyingGlass,
  Plus,
  ShieldCheck,
  Trash,
} from '@phosphor-icons/react';
import { api } from '../../lib/api';
import type { AssetRecord, Severity } from '../../lib/types';
import { cn, formatRelative } from '../../lib/utils';
import { useAccount } from './AccountLayout';
import { Button, ButtonLink } from '../../components/ui/Button';
import { RiskBadge } from '../../components/ui/Badge';
import { Breadcrumb } from '../../components/ui/Breadcrumb';
import { SeveritySplit } from './AccountCharts';
import { Card, EmptyState, PageHeader, StatCard } from '../../components/account/Cards';
import { Container } from '../../components/ui/Container';

const riskOptions: Array<'all' | Severity> = ['all', 'critical', 'high', 'medium', 'low', 'info'];

const inputClass =
  'h-9 w-full rounded border border-line bg-surface pl-9 pr-3 text-[0.8125rem] text-ink outline-none transition focus:border-brand-400 focus:ring-4 focus:ring-brand-500/10';

const chipClass = (active: boolean) =>
  cn(
    'rounded px-2.5 py-1.5 text-[0.8125rem] font-medium capitalize transition',
    active ? 'bg-brand-500 text-white' : 'bg-surface-soft text-muted hover:text-ink dark:bg-white/5 dark:hover:text-ink',
  );

export function AssetsPage() {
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

  const queryClient = useQueryClient();
  const [query, setQuery] = useState('');
  const [risk, setRisk] = useState<'all' | Severity>('all');

  const assetsQuery = useQuery({
    queryKey: ['account-assets'],
    queryFn: () => api.accountAssets(),
    staleTime: 60_000,
  });

  const assets = assetsQuery.data?.assets ?? [];
  const filtered = useMemo(() => {
    const needle = query.trim().toLowerCase();
    return assets.filter((asset) => {
      if (risk !== 'all' && asset.latest_risk !== risk) return false;
      if (!needle) return true;
      return asset.hostname.toLowerCase().includes(needle) || asset.target.toLowerCase().includes(needle);
    });
  }, [query, risk, assets]);

  const needsAttention = assets.filter(
    (asset) => asset.latest_risk === 'critical' || asset.latest_risk === 'high',
  ).length;

  const deleteAsset = useMutation({
    mutationFn: (id: number) => api.accountAssetDelete(id),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['account-assets'] });
    },
    onError: (err) =>
      alert(err instanceof Error ? err.message : 'Could not delete asset.'),
  });

  return (
    <div className="space-y-5">
      <Breadcrumb
        items={[
          { label: 'Assets', current: true },
        ]}
      />
      <PageHeader
        title="Assets"
        description="Tracked hostnames with their latest assessment risk."
        actions={
          <ButtonLink to="/account/new" size="sm">
            <Plus className="h-3.5 w-3.5" weight="bold" />
            Add target
          </ButtonLink>
        }
      />

      <div className="grid gap-3 sm:grid-cols-3">
        <StatCard label="Assets tracked" value={assets.length} detail="Hostnames with saved reports" icon={Globe} />
        <StatCard label="Needs attention" value={needsAttention} detail="Critical or high findings" icon={Crosshair} />
        <StatCard
          label="Total scans"
          value={assets.reduce((sum, a) => sum + (a.scan_count || 0), 0)}
          detail="Across all assets"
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

        {assetsQuery.isLoading ? (
          <div className="grid gap-3 p-4 md:grid-cols-2">
            {[0, 1, 2, 3].map((item) => (
              <div key={item} className="h-44 animate-pulse rounded border border-line bg-surface-soft" />
            ))}
          </div>
        ) : filtered.length ? (
          <div className="grid gap-3 p-4 md:grid-cols-2">
            {filtered.map((asset) => (
              <article
                key={asset.id}
                className="flex flex-col rounded border border-line bg-surface p-4 transition hover:border-brand-200"
              >
                <div className="flex items-start justify-between gap-3">
                  <div className="flex min-w-0 items-center gap-2.5">
                    <span className="flex h-8 w-8 shrink-0 items-center justify-center rounded bg-surface-soft text-[0.8125rem] font-semibold text-muted">
                      {asset.hostname.charAt(0).toUpperCase()}
                    </span>
                    <div className="min-w-0">
                      <Link
                        to={`/runs/${asset.latest_run_id}`}
                        className="block truncate text-[0.8125rem] font-medium text-ink hover:text-brand-600"
                      >
                        {asset.hostname}
                      </Link>
                      <p className="mt-0.5 truncate text-[0.8125rem] text-muted">{asset.target}</p>
                    </div>
                  </div>
                  <RiskBadge risk={asset.latest_risk} className="shrink-0 px-2 py-1 text-[0.6875rem]" />
                </div>

                <div className="mt-4 grid grid-cols-3 gap-2 rounded border border-line bg-surface-soft/40 p-3">
                  <div>
                    <p className="text-[0.75rem] text-muted">Scans</p>
                    <p className="mt-0.5 text-[0.9375rem] font-semibold text-ink">{asset.scan_count}</p>
                  </div>
                  <div>
                    <p className="text-[0.75rem] text-muted">Last scanned</p>
                    <p className="mt-0.5 text-[0.9375rem] font-semibold text-ink">
                      {asset.last_scanned_at ? formatRelative(asset.last_scanned_at) : '—'}
                    </p>
                  </div>
                  <div>
                    <p className="text-[0.75rem] text-muted">Status</p>
                    <p className="mt-0.5 text-[0.9375rem] font-semibold text-ink">
                      {asset.authorized ? 'Authorized' : 'Unauthorized'}
                    </p>
                  </div>
                </div>

                <div className="mt-3">
                  <div className="flex items-center justify-between gap-2 text-[0.8125rem] text-muted">
                    <span className="flex flex-wrap gap-1.5">
                      {asset.tags.length > 0 ? asset.tags.map((t) => (
                        <span key={t} className="px-1.5 py-0.5 text-[0.62rem] rounded bg-surface-soft text-muted">
                          {t}
                        </span>
                      )) : '—'}
                    </span>
                    <span>{asset.last_seen_at ? formatRelative(asset.last_seen_at) : 'Never'}</span>
                  </div>
                </div>

                <div className="mt-4 flex items-center justify-between gap-2 border-t border-line pt-3">
                  {asset.latest_run_id ? (
                    <Link
                      to={`/runs/${asset.latest_run_id}`}
                      className="inline-flex items-center gap-1.5 text-[0.8125rem] font-medium text-brand-600 dark:text-brand-400"
                    >
                      Latest report
                      <ArrowUpRight className="h-3.5 w-3.5" />
                    </Link>
                  ) : (
                    <span className="text-[0.8125rem] text-muted">No scan yet</span>
                  )}
                  {asset.latest_run_id && (
                    <ButtonLink
                      to={`/account/new?target=${encodeURIComponent(asset.target)}`}
                      variant="secondary"
                      size="sm"
                      className="h-8 text-[0.8125rem]"
                    >
                      Re-test
                      <ArrowRight className="h-3 w-3" />
                    </ButtonLink>
                  )}
                  <Button
                    variant="secondary"
                    size="sm"
                    disabled={deleteAsset.isPending}
                    onClick={() => {
                      if (window.confirm('Remove this asset from your inventory? This does not delete scan reports.')) {
                        deleteAsset.mutate(asset.id);
                      }
                    }}
                  >
                    <Trash className="h-3.5 w-3.5" />
                    Remove
                  </Button>
                </div>
              </article>
            ))}
          </div>
        ) : assets.length ? (
          <EmptyState
            icon={Globe}
            title="No assets match those filters"
            body="Try a different hostname or risk level."
          />
        ) : (
          <EmptyState
            icon={Globe}
            title="No assets yet"
            body="Run an assessment while signed in to start tracking targets."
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
