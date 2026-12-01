import { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { useSearchParams } from 'react-router-dom';
import { api } from '../../lib/api';
import { formatRelative } from '../../lib/utils';
import { useAccount } from './AccountLayout';
import { ScanConsole } from '../../components/ScanConsole';
import { Container } from '../../components/ui/Container';
import { DashboardIcon } from '../../components/account/DashboardIcon';
import { AccountLoading } from './AccountLoading';

export function NewAssessmentPage() {
  const { account } = useAccount();
  const [searchParams] = useSearchParams();
  const [selectedTarget, setSelectedTarget] = useState(searchParams.get('target') ?? '');
  const [scanKey, setScanKey] = useState(0);
  const fullAccess = Boolean(account?.entitlements.full_report);
  const analytics = useQuery({
    queryKey: ['account-analytics', 30],
    queryFn: () => api.accountAnalytics(30),
    staleTime: 60_000,
  });

  function useTarget(target: string) {
    setSelectedTarget(target);
    setScanKey((value) => value + 1);
    document.getElementById('assessment-form')?.scrollIntoView({ behavior: 'smooth', block: 'start' });
  }

  if (!account || !account.user) {
    return (
      <Container className="py-6">
        <AccountLoading label="Loading assessment" />
      </Container>
    );
  }

  const targets = analytics.data?.targets ?? [];

  return (
    <div className="space-y-6">
      <section id="assessment-form" className="scroll-mt-24 rounded-sm border border-line bg-surface">
        <div className="flex flex-col gap-1 border-b border-line px-5 py-4 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <div className="flex items-center gap-2">
              <DashboardIcon name="Plus" className="h-4 w-4 text-muted" />
              <h1 className="text-[1.1rem] font-semibold text-ink">New assessment</h1>
            </div>
            <p className="mt-1.5 text-[0.8rem] text-muted">
              {fullAccess ? 'Run a bounded assessment on an authorized target.' : 'One limited check every 24 hours.'}
            </p>
          </div>
          <span className="text-[0.75rem] font-medium text-muted">
            {fullAccess ? 'Full access' : 'Free preview'}
          </span>
        </div>

        <ScanConsole
          key={`${scanKey}-${selectedTarget}`}
          className="rounded-none border-0 border-t-0 shadow-none"
          fullAccess={fullAccess}
          initialTarget={selectedTarget}
          upgradePrice={account.checkout.price || undefined}
        />
      </section>

      <section className="rounded-sm border border-line bg-surface">
        <div className="flex items-center justify-between border-b border-line px-5 py-3.5">
          <div className="flex items-center gap-2">
            <DashboardIcon name="Globe" className="h-4 w-4 text-muted" />
            <h2 className="text-[0.9rem] font-semibold text-ink">Recent targets</h2>
          </div>
          <span className="text-[0.75rem] text-muted">{targets.length}</span>
        </div>
        {targets.length ? (
          <div className="divide-y divide-line">
            {targets.slice(0, 5).map((target) => (
              <button
                key={target.host}
                type="button"
                onClick={() => useTarget(target.target)}
                className="flex w-full items-center justify-between gap-3 px-5 py-3.5 text-left transition hover:bg-surface-soft"
              >
                <div className="min-w-0">
                  <p className="truncate text-[0.85rem] font-medium text-ink">{target.host}</p>
                  <p className="mt-0.5 text-[0.75rem] text-muted">
                    {target.findings} findings · {formatRelative(target.last_scan)}
                  </p>
                </div>
                <DashboardIcon name="CaretRight" className="h-4 w-4 text-muted" />
              </button>
            ))}
          </div>
        ) : (
          <p className="px-5 py-4 text-[0.8rem] text-muted">
            Targets you scan will appear here for quick re-tests.
          </p>
        )}
      </section>
    </div>
  );
}
