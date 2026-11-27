import { useEffect, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useNavigate, useSearchParams } from 'react-router-dom';
import { api, ApiError } from '../../lib/api';
import type { VerifyPayload } from '../../lib/types';
import { formatRelative } from '../../lib/utils';
import { useAccount } from './AccountLayout';
import { ScanForm } from '../../components/ScanForm';
import { ButtonLink } from '../../components/ui/Button';
import { ScanProgressScreen } from '../../components/ui/ScanProgressScreen';
import { Container } from '../../components/ui/Container';
import { DashboardIcon } from '../../components/account/DashboardIcon';
import { AccountLoading } from './AccountLoading';

export function NewAssessmentPage() {
  const { account } = useAccount();
  const navigate = useNavigate();
  const [searchParams] = useSearchParams();
  const [selectedTarget, setSelectedTarget] = useState(searchParams.get('target') ?? '');
  const [scanKey, setScanKey] = useState(0);
  const fullAccess = Boolean(account?.entitlements.full_report);
  const analytics = useQuery({
    queryKey: ['account-analytics', 30],
    queryFn: () => api.accountAnalytics(30),
    staleTime: 60_000,
  });

  const [jobId, setJobId] = useState(() => window.sessionStorage.getItem('vulncult.activeAssessment') ?? '');
  const scan = useMutation({
    mutationFn: (payload: VerifyPayload) => api.verify(payload),
    onSuccess: (run) => navigate(`/runs/${run.id}`),
  });
  const queue = useMutation({
    mutationFn: (payload: VerifyPayload) => api.createAssessment(payload),
    onSuccess: (job) => {
      window.sessionStorage.setItem('vulncult.activeAssessment', job.id);
      setJobId(job.id);
    },
  });
  const job = useQuery({
    queryKey: ['assessment-job', jobId],
    queryFn: () => api.assessmentJob(jobId),
    enabled: Boolean(jobId),
    refetchInterval: (query) => {
      const status = query.state.data?.status;
      return status === 'succeeded' || status === 'failed' ? false : 1500;
    },
  });
  const queryClient = useQueryClient();

  const cancelMutation = useMutation({
    mutationFn: (id: string) => api.cancelAssessment(id),
    onSuccess: () => {
      window.sessionStorage.removeItem('vulncult.activeAssessment');
      setJobId('');
      queryClient.invalidateQueries({ queryKey: ['assessment-job'] });
    },
  });

  useEffect(() => {
    if (job.data?.status === 'succeeded' && job.data.run_id) {
      window.sessionStorage.removeItem('vulncult.activeAssessment');
      navigate(`/runs/${job.data.run_id}`);
    }
  }, [job.data, navigate]);

  function useTarget(target: string) {
    setSelectedTarget(target);
    setScanKey((value) => value + 1);
    document.getElementById('assessment-form')?.scrollIntoView({ behavior: 'smooth', block: 'start' });
  }

  const activeJob = jobId && job.data && !['succeeded', 'failed'].includes(job.data.status);
  const scanError = scan.error instanceof Error ? scan.error.message : null;
  const queueError = queue.error instanceof Error ? queue.error.message : null;
  const jobError = job.data?.status === 'failed' ? job.data.error || 'The assessment failed.' : null;
  const error = queueError ?? scanError ?? jobError;
  const limitReached = scan.error instanceof ApiError && scan.error.code === 'free_scan_limit';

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

        <div className="p-5">
          <ScanForm
            key={`${scanKey}-${selectedTarget}`}
            loading={scan.isPending || queue.isPending || Boolean(activeJob)}
            serverError={error}
            initialTarget={selectedTarget}
            initialProfile={fullAccess ? 'full' : 'free'}
            profiles={
              fullAccess
                ? ['full', 'web', 'transport', 'exposure', 'email', 'edge', 'infrastructure', 'php']
                : ['free']
            }
            onRun={(payload) => (fullAccess ? queue.mutate(payload) : scan.mutate(payload))}
          />

          {activeJob && job.data ? (
            <ScanProgressScreen
              progress={job.data.progress}
              stage={job.data.stage}
              currentModule={job.data.current_module}
              totalModules={job.data.total_modules}
              estimatedTimeRemaining={job.data.estimated_time_remaining}
              modulesCompleted={job.data.modules_completed}
              onCancel={() => cancelMutation.mutate(jobId)}
            />
          ) : null}

          {limitReached ? (
            <div className="mt-4 flex flex-col gap-3 rounded-sm border border-brand-200 bg-brand-50/60 p-4 dark:border-brand-500/25 dark:bg-brand-500/[0.06] sm:flex-row sm:items-center sm:justify-between">
              <div>
                <p className="text-[0.85rem] font-semibold text-ink">Today’s free check is used</p>
                <p className="mt-0.5 text-[0.78rem] text-muted">Upgrade for full assessments and exports.</p>
              </div>
              <ButtonLink to="/checkout/business" size="sm">
                Upgrade for {account.checkout.price || 'GH₵29'}/mo
              </ButtonLink>
            </div>
          ) : null}
        </div>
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
