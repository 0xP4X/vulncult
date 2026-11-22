import { useEffect, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useNavigate, useSearchParams } from 'react-router-dom';
import {
  ArrowRight,
  CheckCircle,
  Clock,
  Globe,
  Lock,
  ShieldCheck,
  WarningCircle,
} from '@phosphor-icons/react';
import { api, ApiError } from '../../lib/api';
import type { VerifyPayload } from '../../lib/types';
import { cn, formatRelative } from '../../lib/utils';
import { useAccount } from './AccountLayout';
import { ScanForm } from '../../components/ScanForm';
import { ButtonLink } from '../../components/ui/Button';
import { ScanProgressScreen } from '../../components/ui/ScanProgressScreen';
import { Container } from '../../components/ui/Container';

export function NewAssessmentPage() {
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

  const navigate = useNavigate();
  const [searchParams] = useSearchParams();
  const [selectedTarget, setSelectedTarget] = useState(searchParams.get('target') ?? '');
  const [scanKey, setScanKey] = useState(0);
  const fullAccess = account.entitlements.full_report;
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

  return (
    <div className="grid gap-5 xl:grid-cols-[minmax(0,1.35fr)_minmax(300px,0.65fr)] xl:items-start">
      <div className="space-y-5">
        <section id="assessment-form" className="scroll-mt-24 rounded-lg border border-line bg-surface p-5 shadow-soft sm:p-6">
          <div className="flex items-start justify-between gap-4">
            <div>
              <p className="text-[0.62rem] font-bold tracking-[0.04em] text-brand-600 dark:text-brand-400">
                Authorized assessment
              </p>
              <h2 className="mt-1 font-display text-[1.35rem] font-bold tracking-[-0.03em] text-ink">
                Scan a target
              </h2>
              <p className="mt-1.5 max-w-xl text-[0.78rem] leading-6 text-muted">
                {fullAccess
                  ? 'Choose a profile and run a bounded assessment. Results save to this account automatically.'
                  : 'Free accounts can run one limited check every 24 hours using the headers and cookies modules.'}
              </p>
            </div>
            <span className={cn('flex h-9 w-9 shrink-0 items-center justify-center rounded', fullAccess ? 'bg-emerald-50 text-emerald-600 dark:bg-emerald-500/10 dark:text-emerald-300' : 'bg-surface-soft text-muted')}>
              {fullAccess ? <ShieldCheck className="h-4 w-4" weight="bold" /> : <Lock className="h-4 w-4" weight="bold" />}
            </span>
          </div>

          <div className="mt-5 rounded border border-line bg-surface-soft/40 p-3">
            <div className="flex flex-wrap items-center gap-x-5 gap-y-2 text-[0.68rem] text-muted">
              <span className="inline-flex items-center gap-1.5">
                <CheckCircle className="h-3.5 w-3.5 text-emerald-600" weight="fill" />
                {fullAccess ? 'All 27 modules available' : 'Headers + cookies only'}
              </span>
              <span className="inline-flex items-center gap-1.5">
                <Clock className="h-3.5 w-3.5 text-brand-500" />
                {fullAccess ? 'No daily scan limit' : '1 check per 24 hours'}
              </span>
              <span className="inline-flex items-center gap-1.5">
                <Lock className="h-3.5 w-3.5 text-brand-500" />
                {fullAccess ? 'Full evidence retained' : 'Preview findings'}
              </span>
            </div>
          </div>

          <ScanForm
            key={`${scanKey}-${selectedTarget}`}
            loading={scan.isPending || queue.isPending || Boolean(activeJob)}
            serverError={error}
            initialTarget={selectedTarget}
            initialProfile={fullAccess ? 'full' : 'free'}
            profiles={fullAccess ? ['full', 'web', 'transport', 'exposure', 'email', 'edge', 'infrastructure', 'php'] : ['free']}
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
            <div className="mt-4 rounded border border-brand-200 bg-brand-50/60 p-4 dark:border-brand-500/25 dark:bg-brand-500/[0.06]">
              <p className="text-[0.8rem] font-bold text-ink">Today’s free check is used</p>
              <p className="mt-1 text-[0.74rem] leading-5 text-muted">
                Upgrade for unlimited full assessments, evidence, exports and API access.
              </p>
              <ButtonLink to="/checkout/business" size="sm" className="mt-3">
                Unlock Business for {account.checkout.price || 'GH₵29'}/mo
                <ArrowRight className="h-3.5 w-3.5" />
              </ButtonLink>
            </div>
          ) : null}
        </section>

        <section className="rounded-lg border border-line bg-surface p-5 shadow-soft">
          <h3 className="font-display text-[1rem] font-bold text-ink">Before you scan</h3>
          <div className="mt-3 grid gap-4 sm:grid-cols-3">
            {[
              ['Authorization', 'Only scan systems you own or have written permission to test. Your attestation is timestamped and saved with the report.'],
              ['Bounded checks', 'VulnCult performs passive, non-destructive configuration checks. It does not exploit targets or modify data.'],
              ['Public scope', 'Private, loopback, link-local and metadata addresses are blocked before any request is sent.'],
            ].map(([title, body]) => (
              <div key={title}>
                <p className="text-[0.76rem] font-bold text-ink">{title}</p>
                <p className="mt-1 text-[0.7rem] leading-5 text-muted">{body}</p>
              </div>
            ))}
          </div>
        </section>
      </div>

      <aside className="space-y-4">
        <section className="rounded-lg border border-line bg-surface p-5 shadow-soft">
          <div className="flex items-center justify-between gap-3">
            <div className="flex items-center gap-2">
              <Globe className="h-4 w-4 text-brand-500" weight="bold" />
              <h3 className="font-display text-[0.96rem] font-bold text-ink">Recent targets</h3>
            </div>
            <span className="text-[0.62rem] text-muted">{analytics.data?.targets.length ?? 0}</span>
          </div>
          {analytics.data?.targets.length ? (
            <div className="mt-3 space-y-1">
              {analytics.data.targets.slice(0, 6).map((target) => (
                <button
                  key={target.host}
                  type="button"
                  onClick={() => useTarget(target.target)}
                  className="flex w-full items-center justify-between gap-3 rounded px-2 py-2 text-left transition hover:bg-surface-soft"
                >
                  <div className="min-w-0">
                    <p className="truncate text-[0.74rem] font-semibold text-ink">{target.host}</p>
                    <p className="mt-0.5 text-[0.62rem] text-muted">
                      {target.findings} findings · {formatRelative(target.last_scan)}
                    </p>
                  </div>
                  <ArrowRight className="h-3.5 w-3.5 shrink-0 text-muted" />
                </button>
              ))}
            </div>
          ) : (
            <p className="mt-3 text-[0.72rem] leading-5 text-muted">
              Targets you scan will appear here for quick re-tests.
            </p>
          )}
        </section>

        <section className="rounded-lg border border-line bg-surface p-5 shadow-soft">
          <h3 className="text-[0.8rem] font-bold text-ink">What you will get</h3>
          <ul className="mt-3 space-y-2.5">
            {(fullAccess
              ? ['Full findings and evidence', 'Prioritised remediation guidance', 'Exportable PDF and JSON', 'Coverage and skipped-check details']
              : ['Preview of 1 finding', '3 check results', 'Upgrade path to full evidence', 'Report saved to your account']
            ).map((item) => (
              <li key={item} className="flex items-start gap-2 text-[0.72rem] leading-5 text-muted">
                <CheckCircle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-emerald-600" weight="fill" />
                {item}
              </li>
            ))}
          </ul>
        </section>

        <section className="rounded-lg border border-line bg-surface-soft/60 p-5">
          <p className="flex items-center gap-2 text-[0.74rem] font-bold text-ink">
            <WarningCircle className="h-4 w-4 text-amber-600" weight="fill" />
            Need a custom scope?
          </p>
          <p className="mt-1 text-[0.7rem] leading-5 text-muted">
            Authenticated testing, multiple targets or audit evidence can be scoped with Enterprise.
          </p>
          <ButtonLink to="/contact-sales" variant="secondary" size="sm" className="mt-3 w-full">
            Contact sales
          </ButtonLink>
        </section>
      </aside>
    </div>
  );
}
