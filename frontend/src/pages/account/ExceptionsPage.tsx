import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Plus, SealCheck, Trash, WarningCircle } from '@phosphor-icons/react';
import { api } from '../../lib/api';
import type { FindingException } from '../../lib/types';
import { cn, formatDay } from '../../lib/utils';
import { Button, ButtonLink } from '../../components/ui/Button';
import { Breadcrumb } from '../../components/ui/Breadcrumb';
import { Card, EmptyState, PageHeader } from '../../components/account/Cards';

const kindLabels: Record<FindingException['kind'], string> = {
  false_positive: 'False positive',
  accepted_risk: 'Accepted risk',
  remediated: 'Remediated elsewhere',
};

const statusTone: Record<FindingException['status'], string> = {
  active: 'border-brand-200 bg-brand-50 text-brand-700 dark:border-brand-500/30 dark:bg-brand-500/10 dark:text-brand-300',
  expired: 'border-red-200 bg-red-50 text-red-700 dark:border-red-500/30 dark:bg-red-500/10 dark:text-red-300',
  revoked: 'border-line bg-surface-soft text-muted',
};

const inputClass =
  'h-9 w-full rounded border border-line bg-surface px-3 text-[0.8125rem] text-ink outline-none transition focus:border-brand-400 focus:ring-4 focus:ring-brand-500/10';

export function ExceptionsPage() {
  const queryClient = useQueryClient();
  const [checkId, setCheckId] = useState('');
  const [pattern, setPattern] = useState('');
  const [kind, setKind] = useState<FindingException['kind']>('false_positive');
  const [reason, setReason] = useState('');
  const [days, setDays] = useState('30');
  const [error, setError] = useState<string | null>(null);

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
    },
    onError: (err) => setError(err instanceof Error ? err.message : 'Could not add exception.'),
  });

  const revoke = useMutation({
    mutationFn: (id: number) => api.accountExceptionRevoke(id),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ['account-exceptions'] }),
    onError: (err) => setError(err instanceof Error ? err.message : 'Could not revoke exception.'),
  });

  if (exceptionsQuery.isLoading) {
    return (
      <div className="flex h-64 items-center justify-center rounded border border-line bg-surface">
        <span className="h-5 w-5 animate-spin rounded-full border-2 border-brand-500 border-t-transparent" />
      </div>
    );
  }

  return (
    <div className="space-y-5">
      <Breadcrumb
        items={[
          { label: 'Exceptions', current: true },
        ]}
      />
      <PageHeader
        title="Exceptions"
        description="Waive findings that don't apply to your environment."
      />

      <Card>
        <form
          className="border-b border-line p-4"
          onSubmit={(event) => {
            event.preventDefault();
            setError(null);
            create.mutate();
          }}
        >
          <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
            <label className="block">
              <span className="text-[0.78rem] font-semibold text-muted">Check ID</span>
              <input
                value={checkId}
                onChange={(event) => setCheckId(event.target.value)}
                placeholder="security_headers"
                required
                className={`${inputClass} mt-1 font-mono`}
              />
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
            <Button type="submit" size="md" disabled={create.isPending} className="shrink-0">
              <Plus className="h-3.5 w-3.5" weight="bold" />
              {create.isPending ? 'Adding…' : 'Add exception'}
            </Button>
          </div>
          {error ? (
            <p
              role="alert"
              className="mt-3 rounded border border-red-200 bg-red-50 px-3 py-2 text-[0.78rem] font-medium text-red-700 dark:border-red-500/25 dark:bg-red-500/10 dark:text-red-300"
            >
              {error}
            </p>
          ) : null}
        </form>

        {exceptions.length ? (
          <div className="divide-y divide-line">
            {exceptions.map((exception) => (
              <div
                key={exception.id}
                className="flex flex-col gap-2 px-4 py-3.5 transition hover:bg-surface-soft/40 sm:flex-row sm:items-center"
              >
                <div className="min-w-0 flex-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-mono text-[0.8rem] font-semibold text-ink">
                      {exception.check_id}
                    </span>
                    <span
                      className={cn(
                        'rounded border px-1.5 py-0.5 text-[0.62rem] font-bold uppercase tracking-[0.05em]',
                        statusTone[exception.status],
                      )}
                    >
                      {exception.status}
                    </span>
                    <span className="text-[0.72rem] text-muted">{kindLabels[exception.kind]}</span>
                  </div>
                  <p className="mt-1 truncate text-[0.78rem] text-muted">
                    {exception.reason || 'No reason recorded'}
                    {exception.target_pattern ? ` · ${exception.target_pattern}` : ' · all targets'}
                  </p>
                  <p className="mt-0.5 text-[0.72rem] text-muted">
                    {exception.expires_at
                      ? `Expires ${formatDay(exception.expires_at)}`
                      : 'No expiry'}
                  </p>
                </div>
                {exception.status === 'active' ? (
                  <Button
                    variant="secondary"
                    size="sm"
                    disabled={revoke.isPending}
                    onClick={() => revoke.mutate(exception.id)}
                    className="shrink-0"
                  >
                    <Trash className="h-3.5 w-3.5" />
                    Revoke
                  </Button>
                ) : null}
              </div>
            ))}
          </div>
        ) : (
          <EmptyState
            icon={SealCheck}
            title="No exceptions yet"
            body="Add one above to waive a finding. Exceptions are scoped to your account and expire on the date you set."
          >
            <ButtonLink to="/account/findings" variant="secondary" size="sm">
              Review findings
            </ButtonLink>
          </EmptyState>
        )}
      </Card>

      <p className="flex items-start gap-2 text-[0.8125rem] leading-6 text-muted">
        <WarningCircle className="mt-1 h-3.5 w-3.5 shrink-0" />
        {effective.length} exception{effective.length === 1 ? '' : 's'} currently effective. Exceptions
        never mutate a stored report; exports and report views recompute over the overlay, and every
        change is written to the audit log.
      </p>
    </div>
  );
}
