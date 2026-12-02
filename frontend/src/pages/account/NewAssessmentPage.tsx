import { useCallback, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { useSearchParams } from 'react-router-dom';
import { api } from '../../lib/api';
import { formatRelative } from '../../lib/utils';
import { useAccount } from './AccountLayout';
import { ScanConsole } from '../../components/ScanConsole';
import { Container } from '../../components/ui/Container';
import { DashboardIcon, type DashboardIconName } from '../../components/account/DashboardIcon';
import { Card, CardHeader, PageHeader } from '../../components/account/Cards';
import { RiskMark } from '../../components/account/RiskMark';
import { AccountLoading } from './AccountLoading';

export function NewAssessmentPage() {
  const { account } = useAccount();
  const [searchParams] = useSearchParams();
  const [selectedTarget, setSelectedTarget] = useState(searchParams.get('target') ?? '');
  const [scanKey, setScanKey] = useState(0);
  const [running, setRunning] = useState(false);
  const onPhaseChange = useCallback((phase: string) => setRunning(phase !== 'idle'), []);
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
    <div className="space-y-5">
      <PageHeader
        title="New assessment"
        description={
          fullAccess
            ? 'Run a bounded, non-destructive assessment on a site you are authorized to test.'
            : 'Free preview: one limited check every 24 hours.'
        }
      />

      <div className={running ? 'mx-auto max-w-3xl' : 'grid gap-5 xl:grid-cols-[minmax(0,1fr)_18rem]'}>
        <section id="assessment-form" className="scroll-mt-24 min-w-0">
          <ScanConsole
            key={`${scanKey}-${selectedTarget}`}
            fullAccess={fullAccess}
            initialTarget={selectedTarget}
            upgradePrice={account.checkout.price || undefined}
            onPhaseChange={onPhaseChange}
          />
        </section>

        {running ? null : (
        <aside className="space-y-5">
          <Card>
            <CardHeader title="Recent targets" description="Select one to re-test" />
            {targets.length ? (
              <ul className="divide-y divide-line">
                {targets.slice(0, 6).map((target) => (
                  <li key={target.host}>
                    <button
                      type="button"
                      onClick={() => useTarget(target.target)}
                      className="flex w-full items-center gap-3 px-4 py-3 text-left transition hover:bg-surface-soft/60"
                    >
                      <RiskMark risk={target.risk} size={28} />
                      <span className="min-w-0 flex-1">
                        <span className="block truncate font-mono text-[0.8rem] font-medium text-ink">{target.host}</span>
                        <span className="text-[0.72rem] text-muted">
                          {target.findings} {target.findings === 1 ? 'finding' : 'findings'}, {formatRelative(target.last_scan)}
                        </span>
                      </span>
                    </button>
                  </li>
                ))}
              </ul>
            ) : (
              <p className="px-4 py-4 text-[0.78rem] leading-5 text-muted">Targets you assess appear here for one-click re-tests.</p>
            )}
          </Card>

          <Card className="p-4">
            <p className="text-[0.82rem] font-semibold text-ink">Before you scan</p>
            <ul className="mt-3 space-y-2.5 text-[0.76rem] leading-5 text-muted">
              {[
                ['LockKey', 'You own the site or have written permission to test it.'],
                ['Crosshair', 'Scope is checked before any request is sent.'],
                ['ShieldCheck', 'Checks observe only: no payloads, no writes.'],
              ].map(([icon, text]) => (
                <li key={text} className="flex gap-2.5">
                  <DashboardIcon name={icon as DashboardIconName} weight="duotone" className="mt-0.5 h-4 w-4 text-brand-500" />
                  {text}
                </li>
              ))}
            </ul>
          </Card>
        </aside>
        )}
      </div>
    </div>
  );
}
