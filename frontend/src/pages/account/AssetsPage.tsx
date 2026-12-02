import { useMemo, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Link, useSearchParams } from 'react-router-dom';
import { api } from '../../lib/api';
import type { Severity } from '../../lib/types';
import { cn, formatRelative } from '../../lib/utils';
import { useAccount } from './AccountLayout';
import { Button, ButtonLink } from '../../components/ui/Button';
import { RiskBadge } from '../../components/ui/Badge';
import { Card, EmptyState, PageHeader, StatCard } from '../../components/account/Cards';
import { Container } from '../../components/ui/Container';
import { AccountLoading } from './AccountLoading';

const riskOptions: Array<'all' | Severity> = ['all', 'critical', 'high', 'medium', 'low', 'info'];

const chipClass = (active: boolean) =>
  cn(
    'rounded-sm px-2.5 py-1.5 text-[0.8125rem] font-medium capitalize transition',
    active ? 'bg-brand-500 text-white' : 'bg-surface-soft text-muted hover:text-ink dark:bg-white/5 dark:hover:text-ink',
  );

export function AssetsPage() {
  const { account } = useAccount();
  const queryClient = useQueryClient();
  const [searchParams] = useSearchParams();
  const [query, setQuery] = useState(() => searchParams.get('q') ?? '');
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
    onError: (err) => alert(err instanceof Error ? err.message : 'Could not delete asset.'),
  });

  if (!account || !account.user) {
    return (
      <section className="py-6 sm:py-8">
        <Container>
          <AccountLoading label="Loading assets" />
        </Container>
      </section>
    );
  }

  return (
    <div className="space-y-5">
      <PageHeader
        title="Assets"
        description="Tracked hostnames with their latest assessment risk."
        actions={
          <ButtonLink to="/account/new" size="sm">
            Add target
          </ButtonLink>
        }
      />

      <div className="grid gap-3 sm:grid-cols-3">
        <StatCard label="Assets tracked" value={assets.length} detail="Hostnames with saved reports" />
        <StatCard label="Needs attention" value={needsAttention} detail="Critical or high findings" />
        <StatCard
          label="Total scans"
          value={assets.reduce((sum, a) => sum + (a.scan_count || 0), 0)}
          detail="Across all assets"
        />
      </div>

      <Card>
        <div className="flex flex-col gap-3 border-b border-line p-4 sm:flex-row sm:items-center sm:justify-between">
          <label className="block min-w-0 flex-1 sm:max-w-sm">
            <input
              value={query}
              onChange={(event) => setQuery(event.target.value)}
              placeholder="Search assets"
              aria-label="Search assets"
              className="h-9 w-full rounded-sm border border-line bg-surface px-3 text-[0.8125rem] text-ink outline-none transition focus:border-brand-400 focus:ring-2 focus:ring-brand-500/15"
            />
          </label>
          <div className="flex flex-wrap gap-1.5">
            {riskOptions.map((option) => (
              <button key={option} type="button" onClick={() => setRisk(option)} className={chipClass(risk === option)}>
                {option === 'all' ? 'All risk' : option}
              </button>
            ))}
          </div>
        </div>

        {assetsQuery.isLoading ? (
          <div className="grid gap-3 p-4 md:grid-cols-2">
            {[0, 1, 2, 3].map((item) => (
              <div key={item} className="h-44 animate-pulse rounded-sm border border-line bg-surface-soft" />
            ))}
          </div>
        ) : filtered.length ? (
          <div className="grid gap-3 p-4 md:grid-cols-2">
            {filtered.map((asset) => (
              <article
                key={asset.id}
                className="flex flex-col rounded-md border border-line bg-surface p-4 transition hover:border-brand-300"
              >
                <div className="flex items-start justify-between gap-3">
                  <div className="flex min-w-0 items-center gap-3">
                    <AssetMark risk={asset.latest_risk} />
                    <div className="min-w-0">
                      <Link
                        to={asset.latest_run_id ? `/runs/${asset.latest_run_id}` : `/account/new?target=${encodeURIComponent(asset.target)}`}
                        className="block truncate font-mono text-[0.82rem] font-medium text-ink hover:text-brand-600"
                      >
                        {asset.hostname}
                      </Link>
                      <p className="mt-0.5 truncate text-[0.76rem] text-muted">{asset.label || asset.target}</p>
                    </div>
                  </div>
                  <RiskBadge risk={asset.latest_risk} className="shrink-0 px-2 py-1 text-[0.6875rem]" />
                </div>

                <dl className="mt-4 grid grid-cols-3 gap-px overflow-hidden rounded-sm border border-line bg-line text-[0.75rem]">
                  <div className="bg-surface-soft/40 px-3 py-2.5">
                    <dt className="text-muted">Scans</dt>
                    <dd className="mt-0.5 text-[0.9rem] font-semibold tabular-nums text-ink">{asset.scan_count}</dd>
                  </div>
                  <div className="bg-surface-soft/40 px-3 py-2.5">
                    <dt className="text-muted">Last scan</dt>
                    <dd className="mt-0.5 text-[0.9rem] font-semibold text-ink">
                      {asset.last_scanned_at ? formatRelative(asset.last_scanned_at) : 'Never'}
                    </dd>
                  </div>
                  <div className="bg-surface-soft/40 px-3 py-2.5">
                    <dt className="text-muted">Authorization</dt>
                    <dd className={cn('mt-0.5 text-[0.9rem] font-semibold', asset.authorized ? 'text-[var(--status-pass)]' : 'text-muted-strong')}>
                      {asset.authorized ? 'Attested' : 'Not on file'}
                    </dd>
                  </div>
                </dl>

                {asset.tags.length ? (
                  <div className="mt-3 flex flex-wrap gap-1.5">
                    {asset.tags.map((t) => (
                      <span key={t} className="rounded-sm bg-surface-soft px-1.5 py-0.5 text-[0.68rem] text-muted-strong">
                        {t}
                      </span>
                    ))}
                  </div>
                ) : null}

                <div className="mt-auto flex flex-wrap items-center gap-2 border-t border-line pt-3 [margin-top:1rem]">
                  <ButtonLink to={`/account/new?target=${encodeURIComponent(asset.target)}`} size="sm">
                    {asset.latest_run_id ? 'Re-test' : 'Assess now'}
                  </ButtonLink>
                  {asset.latest_run_id ? (
                    <ButtonLink to={`/runs/${asset.latest_run_id}`} variant="secondary" size="sm">
                      Latest report
                    </ButtonLink>
                  ) : null}
                  <button
                    type="button"
                    disabled={deleteAsset.isPending}
                    onClick={() => {
                      if (window.confirm(`Remove ${asset.hostname} from your inventory? Its scan reports are kept.`)) {
                        deleteAsset.mutate(asset.id);
                      }
                    }}
                    className="ml-auto text-[0.76rem] font-medium text-muted hover:text-[var(--severity-critical)]"
                  >
                    Remove
                  </button>
                </div>
              </article>
            ))}
          </div>
        ) : assets.length ? (
          <EmptyState art="search" title="No assets match those filters" body="Try a different hostname or risk level." />
        ) : (
          <EmptyState title="No assets yet" body="Run an assessment while signed in to start tracking targets.">
            <ButtonLink to="/account/new" size="sm">
              Add your first target
            </ButtonLink>
          </EmptyState>
        )}
      </Card>
    </div>
  );
}

const markColor: Record<string, string> = {
  critical: 'var(--severity-critical)',
  high: 'var(--severity-high)',
  medium: 'var(--severity-medium)',
  low: 'var(--severity-low)',
  info: 'var(--status-pass)',
};

/** A small target glyph ringed in the asset's latest risk colour. */
function AssetMark({ risk }: { risk?: string | null }) {
  const color = (risk && markColor[risk]) || 'var(--line-strong)';
  return (
    <svg viewBox="0 0 36 36" className="size-9 shrink-0" aria-hidden="true">
      <circle cx="18" cy="18" r="16" fill={`color-mix(in srgb, ${color} 12%, var(--surface))`} stroke={color} strokeWidth="1.5" />
      <circle cx="18" cy="18" r="9" fill="none" stroke={color} strokeOpacity="0.55" strokeDasharray="1.5 2.5" />
      <circle cx="18" cy="18" r="3" fill={color} />
    </svg>
  );
}
