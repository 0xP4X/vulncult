import { useState } from 'react';
import { useMutation, useQuery } from '@tanstack/react-query';
import { api } from '../../../lib/api';
import { cn } from '../../../lib/utils';
import { Button } from '../../../components/ui/Button';
import { Card } from '../../../components/account/Cards';
import { Notice } from '../../../components/ui/Notice';

const field =
  'h-10 w-full rounded-sm border border-line bg-surface px-3 text-[0.85rem] text-ink outline-none transition focus:border-brand-400 focus:ring-2 focus:ring-brand-500/15';

/** First run: choose the framework and the institution's tier. */
export function ComplianceSetup({ canManage, onCreated }: { canManage: boolean; onCreated: () => void }) {
  const frameworks = useQuery({ queryKey: ['compliance-frameworks'], queryFn: api.complianceFrameworks });
  const framework = frameworks.data?.frameworks[0];
  const [tier, setTier] = useState<number | null>(null);
  const [institution, setInstitution] = useState('');
  const [error, setError] = useState('');
  const create = useMutation({
    mutationFn: () => api.createComplianceProgramme({ framework: framework!.id, tier: tier!, institution_type: institution.trim() }),
    onSuccess: onCreated,
    onError: (err) => setError(err instanceof Error ? err.message : 'Could not create the programme'),
  });

  if (!canManage) {
    return (
      <Card className="p-6">
        <p className="text-[0.9rem] font-semibold text-ink">Compliance hasn’t been set up yet</p>
        <p className="mt-1 text-[0.8rem] text-muted">Ask an owner or admin of your organization to set the framework and tier.</p>
      </Card>
    );
  }

  return (
    <Card className="p-5 sm:p-6">
      <p className="text-[0.72rem] font-semibold uppercase tracking-[0.06em] text-muted">Step 1 of 2</p>
      <h2 className="mt-1 text-[1rem] font-semibold text-ink">Which rules apply to you?</h2>
      <p className="mt-1 max-w-2xl text-[0.8rem] leading-5 text-muted">
        {framework
          ? `${framework.name} (${framework.version}).`
          : frameworks.isLoading
            ? 'Loading…'
            : 'No compliance frameworks are available yet.'}{' '}
        Your tier sets how often each test is due. You can change it later.
      </p>
      {error ? <Notice tone="error" className="mt-4">{error}</Notice> : null}
      <fieldset className="mt-5">
        <legend className="text-[0.78rem] font-medium text-ink">Your tier</legend>
        <div className="mt-2 grid gap-2 sm:grid-cols-2 xl:grid-cols-3">
          {Object.entries(framework?.tiers ?? {}).map(([value, label]) => {
            const selected = tier === Number(value);
            return (
              <button
                key={value}
                type="button"
                onClick={() => setTier(Number(value))}
                aria-pressed={selected}
                className={cn(
                  'rounded-sm border p-3 text-left transition',
                  selected ? 'border-brand-500 bg-brand-50 ring-2 ring-brand-500/20 dark:bg-brand-400/10' : 'border-line hover:border-line-strong',
                )}
              >
                <span className="text-[0.85rem] font-semibold text-ink">Tier {value}</span>
                <span className="mt-0.5 block text-[0.75rem] leading-5 text-muted">{label}</span>
              </button>
            );
          })}
        </div>
      </fieldset>
      <label className="mt-5 block max-w-md">
        <span className="text-[0.78rem] font-medium text-ink">Institution type</span>
        <input value={institution} onChange={(e) => setInstitution(e.target.value)} placeholder="e.g. Microfinance bank" maxLength={64} className={`${field} mt-1.5`} />
      </label>
      <Button className="mt-5" disabled={!framework || !tier || institution.trim().length < 2 || create.isPending} onClick={() => create.mutate()}>
        {create.isPending ? 'Setting up…' : 'Set up compliance'}
      </Button>
    </Card>
  );
}
