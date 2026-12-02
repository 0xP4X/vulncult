import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { api } from '../../lib/api';
import type { FindingException } from '../../lib/types';
import { cn, formatDay } from '../../lib/utils';
import { Button, ButtonLink } from '../../components/ui/Button';
import { Card, EmptyState, PageHeader } from '../../components/account/Cards';
import { AccountLoading } from './AccountLoading';
import { DashboardIcon } from '../../components/account/DashboardIcon';
import { Notice } from '../../components/ui/Notice';

const kindLabels: Record<FindingException['kind'], string> = {
  false_positive: 'False positive',
  accepted_risk: 'Accepted risk',
  remediated: 'Remediated elsewhere',
};

const statusTone: Record<FindingException['status'], string> = {
  active: 'border-brand-200 bg-brand-50 text-brand-700 dark:border-brand-500/30 dark:bg-brand-500/10 dark:text-brand-300',
  expired: 'border-line-strong bg-surface-soft text-muted-strong',
  revoked: 'border-line bg-surface-soft text-muted',
};

const inputClass =
  'h-9 w-full rounded-sm border border-line bg-surface px-3 text-[0.8125rem] text-ink outline-none transition focus:border-brand-400 focus:ring-2 focus:ring-brand-500/15';

export function ExceptionsPage() {
  const queryClient = useQueryClient();
  const [checkId, setCheckId] = useState('');
  const [pattern, setPattern] = useState('');
  const [kind, setKind] = useState<FindingException['kind']>('false_positive');
  const [reason, setReason] = useState('');
  const [days, setDays] = useState('30');
  const [error, setError] = useState<string | null>(null);
  const [formOpen, setFormOpen] = useState(false);
  const suggestions = useQuery({
    queryKey: ['account-analytics', 30],
    queryFn: () => api.accountAnalytics(30),
    staleTime: 60_000,
  });
  const checkOptions = (suggestions.data?.findings ?? []).map((finding) => ({ id: finding.check_id, title: finding.title }));

  const exceptionsQuery = useQuery({
    queryKey: ['account-exceptions'],
    queryFn: () => api.accountExceptions(),
    staleTime: 60_000,
  });

  const exceptions = exceptionsQuery.data?.exceptions ?? [];
  const effective = exceptions.filter((exception) => exception.effective);

  const create = useMutation({
    mutationFn: () =>
      api.accountExceptionCreate({
        check_id: checkId.trim(),
        target_pattern: pattern.trim() || undefined,
        kind,
        reason: reason.trim(),
        expires_in_days: Number(days) || undefined,
      }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['account-exceptions'] });
      setCheckId('');
      setPattern('');
      setKind('false_positive');
      setReason('');
      setDays('30');
      setError(null);
      setFormOpen(false);
    },
    onError: (err) => setError(err instanceof Error ? err.message : 'Could not add exception.'),
  });

  const revoke = useMutation({
    mutationFn: (id: number) => api.accountExceptionRevoke(id),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ['account-exceptions'] }),
    onError: (err) => setError(err instanceof Error ? err.message : 'Could not revoke exception.'),
  });

  if (exceptionsQuery.isLoading) return <AccountLoading label="Loading exceptions" />;

  return (
    <div className="space-y-5">
      <PageHeader
        title="Exceptions"
        description="Waive findings that don't apply to your environment. Every exception expires and is logged."
        actions={
          formOpen ? null : (
            <Button size="sm" onClick={() => setFormOpen(true)}>
              Add exception
            </Button>
          )
        }
      />

      <Card>
        {formOpen ? (
        <form
          className="border-b border-line bg-surface-soft/40 p-4"
          onSubmit={(event) => {
            event.preventDefault();
            setError(null);
            create.mutate();
          }}
        >
          <div className="grid gap-3 sm:grid-cols-2 2xl:grid-cols-4">
            <label className="block">
              <span className="text-[0.78rem] font-semibold text-muted">Check ID</span>
              <input
                value={checkId}
                onChange={(event) => setCheckId(event.target.value)}
                placeholder="security_headers"
                required
                list="exception-check-ids"
                autoFocus
                className={`${inputClass} mt-1 font-mono`}
              />
              <datalist id="exception-check-ids">
                {checkOptions.map((option) => (
                  <option key={option.id} value={option.id}>
                    {option.title}
                  </option>
                ))}
              </datalist>
            </label>
            <label className="block">
              <span className="text-[0.78rem] font-semibold text-muted">Target (optional)</span>
              <input
                value={pattern}
                onChange={(event) => setPattern(event.target.value)}
                placeholder="All targets"
                className={`${inputClass} mt-1`}
              />
            </label>
            <label className="block">
              <span className="text-[0.78rem] font-semibold text-muted">Kind</span>
              <select
                value={kind}
                onChange={(event) => setKind(event.target.value as FindingException['kind'])}
                className={`${inputClass} mt-1`}
              >
                {Object.entries(kindLabels).map(([value, label]) => (
                  <option key={value} value={value}>
                    {label}
                  </option>
                ))}
              </select>
            </label>
            <label className="block">
              <span className="text-[0.78rem] font-semibold text-muted">Expires in (days)</span>
              <input
                type="number"
                value={days}
                onChange={(event) => setDays(event.target.value)}
                min="1"
                max="365"
                className={`${inputClass} mt-1`}
              />
            </label>
          </div>
          <div className="mt-3 flex flex-col gap-3 lg:flex-row lg:items-end">
            <label className="block min-w-0 flex-1">
              <span className="text-[0.78rem] font-semibold text-muted">
                Reason (required for the audit trail)
              </span>
              <input
                value={reason}
                onChange={(event) => setReason(event.target.value)}
                placeholder="Why this finding does not apply"
                required
                className={`${inputClass} mt-1`}
              />
            </label>
            <div className="flex shrink-0 gap-2">
              <Button type="button" variant="ghost" size="md" onClick={() => setFormOpen(false)}>
                Cancel
              </Button>
              <Button type="submit" size="md" disabled={create.isPending}>
                {create.isPending ? 'Adding…' : 'Add exception'}
              </Button>
            </div>
          </div>
          {error ? <Notice tone="error" className="mt-3">{error}</Notice> : null}
        </form>
        ) : null}

        {exceptions.length ? (
          <div className="divide-y divide-line">
            {exceptions.map((exception) => {
              const life = lifetime(exception.created_at, exception.expires_at);
              const tone =
                exception.status !== 'active'
                  ? 'var(--line-strong)'
                  : life === null
                    ? 'var(--brand-500)'
                    : life.left <= 0.15
                      ? 'var(--severity-medium)'
                      : 'var(--brand-500)';
              return (
                <div key={exception.id} className="flex flex-col gap-3 px-5 py-4 sm:flex-row sm:items-center">
                  <span
                    className="flex size-9 shrink-0 items-center justify-center rounded-full border"
                    style={{ color: tone, borderColor: `color-mix(in srgb, ${tone} 40%, var(--line))` }}
                    aria-hidden="true"
                  >
                    <DashboardIcon name="ShieldSlash" weight="duotone" className="h-4 w-4" />
                  </span>
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-mono text-[0.82rem] font-semibold text-ink">{exception.check_id}</span>
                      <span className={cn('rounded-sm border px-1.5 py-0.5 text-[0.68rem] font-semibold', statusTone[exception.status])}>
                        {exception.status === 'active' ? 'Active' : exception.status === 'expired' ? 'Expired' : 'Revoked'}
                      </span>
                      <span className="text-[0.74rem] text-muted">{kindLabels[exception.kind]}</span>
                    </div>
                    <p className="mt-1 truncate text-[0.78rem] text-muted-strong">{exception.reason || 'No reason recorded'}</p>
                    <p className="mt-0.5 text-[0.72rem] text-muted">
                      {exception.target_pattern ? `Applies to ${exception.target_pattern}` : 'Applies to all targets'}
                      {exception.approved_by ? `, added by ${exception.approved_by}` : ''}
                    </p>
                    {life ? (
                      <div className="mt-2 flex max-w-sm items-center gap-2">
                        <div className="h-1 flex-1 overflow-hidden rounded-full bg-surface-soft">
                          <div className="h-full rounded-full" style={{ width: `${Math.max(2, life.left * 100)}%`, background: tone }} />
                        </div>
                        <span className="shrink-0 text-[0.7rem] text-muted">
                          {exception.status !== 'active'
                            ? `Ended ${formatDay(exception.expires_at!)}`
                            : life.daysLeft <= 0
                              ? 'Expires today'
                              : `${life.daysLeft} ${life.daysLeft === 1 ? 'day' : 'days'} left`}
                        </span>
                      </div>
                    ) : (
                      <p className="mt-1 text-[0.7rem] text-muted">No expiry</p>
                    )}
                  </div>
                  {exception.status === 'active' ? (
                    <Button
                      variant="secondary"
                      size="sm"
                      disabled={revoke.isPending}
                      onClick={() => {
                        if (window.confirm(`Revoke the exception for ${exception.check_id}? The finding will count again in reports.`)) {
                          revoke.mutate(exception.id);
                        }
                      }}
                      className="shrink-0"
                    >
                      Revoke
                    </Button>
                  ) : null}
                </div>
              );
            })}
          </div>
        ) : (
          <EmptyState
            title="No exceptions yet"
            body="Waive a finding that doesn't apply, with a reason and an expiry date. Reports recompute; stored evidence is never changed."
          >
            <Button size="sm" onClick={() => setFormOpen(true)}>
              Add exception
            </Button>
            <ButtonLink to="/account/findings" variant="secondary" size="sm">
              Review findings
            </ButtonLink>
          </EmptyState>
        )}
      </Card>

      <p className="text-[0.8125rem] leading-6 text-muted">
        {effective.length} exception{effective.length === 1 ? '' : 's'} currently effective. Exceptions never mutate a
        stored report; exports and report views recompute over the overlay, and every change is written to the audit
        log.
      </p>
    </div>
  );
}

/** Share of an exception's life still remaining, and whole days left. */
function lifetime(created: string, expires: string | null) {
  if (!expires) return null;
  const start = Date.parse(created);
  const end = Date.parse(expires);
  const total = Math.max(end - start, 1);
  const left = Math.min(Math.max((end - Date.now()) / total, 0), 1);
  return { left, daysLeft: Math.max(0, Math.ceil((end - Date.now()) / 86_400_000)) };
}
