import { useEffect, useMemo, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { api } from '../lib/api';
import type { ModuleInfo, ScanProfile } from '../lib/types';
import { useAssessment, type AssessmentController } from '../lib/useAssessment';
import { asSentence, cn } from '../lib/utils';
import { ScanForm, profileMeta, parseTarget } from './ScanForm';
import { ModuleRing, type RingNode } from './graphics/ModuleRing';
import { Button, ButtonLink } from './ui/Button';

const ALL_PROFILES: ScanProfile[] = ['full', 'web', 'transport', 'exposure', 'email', 'edge', 'infrastructure', 'php'];

interface ScanConsoleProps {
  fullAccess: boolean;
  initialTarget?: string;
  /** Business price for the free-limit upsell, e.g. "GH₵29". */
  upgradePrice?: string;
  className?: string;
  /** Lets the page react to a scan starting, e.g. hide a demo illustration. */
  onPhaseChange?: (phase: AssessmentController['phase']) => void;
}

/**
 * The scan entry point used by the homepage and the account. Shows the form,
 * and once a scan starts, turns the same card into a live view of the run.
 */
export function ScanConsole({ fullAccess, initialTarget, upgradePrice, className, onPhaseChange }: ScanConsoleProps) {
  const assessment = useAssessment({ fullAccess });
  useEffect(() => {
    onPhaseChange?.(assessment.phase);
  }, [assessment.phase, onPhaseChange]);
  const catalog = useQuery({ queryKey: ['modules'], queryFn: api.modules, staleTime: 5 * 60_000 });
  const allowed: ScanProfile[] = fullAccess ? ALL_PROFILES : ['free'];

  return (
    <div className={cn('glass-panel overflow-hidden', className)}>
      {assessment.phase === 'idle' ? (
        <div className="p-5 sm:p-6">
          <ScanForm
            onRun={assessment.start}
            allowed={allowed}
            catalogProfiles={catalog.data?.profiles}
            initialTarget={initialTarget ?? assessment.payload?.target ?? ''}
            initialProfile={(assessment.payload?.profile as ScanProfile | undefined) ?? (fullAccess ? 'full' : 'free')}
          />
          {assessment.error ? (
            <div role="alert" className="mt-4 rounded-sm border border-[color-mix(in_srgb,var(--severity-critical)_35%,transparent)] bg-[color-mix(in_srgb,var(--severity-critical)_7%,var(--surface))] px-3.5 py-2.5 text-[0.8rem] leading-5 text-ink">
              <span className="font-semibold">The assessment did not run.</span> {asSentence(assessment.error)}
            </div>
          ) : null}
          {assessment.limitReached ? (
            <div className="mt-4 flex flex-col gap-3 rounded-sm border border-brand-200 bg-brand-50/60 p-4 dark:border-brand-500/25 dark:bg-brand-500/[0.06] sm:flex-row sm:items-center sm:justify-between">
              <div>
                <p className="text-[0.85rem] font-semibold text-ink">Today’s free check is used</p>
                <p className="mt-0.5 text-[0.78rem] leading-5 text-muted">
                  The next one is available 24 hours after your last check. Business runs full assessments without a daily limit.
                </p>
              </div>
              <ButtonLink to="/checkout/business" size="sm" className="shrink-0">
                Upgrade{upgradePrice ? ` for ${upgradePrice}/mo` : ''}
              </ButtonLink>
            </div>
          ) : null}
        </div>
      ) : (
        <LiveScan assessment={assessment} modules={catalog.data?.modules ?? []} profiles={catalog.data?.profiles} />
      )}
    </div>
  );
}

function formatDuration(totalSeconds: number) {
  const s = Math.max(0, Math.round(totalSeconds));
  if (s < 60) return `${s}s`;
  return `${Math.floor(s / 60)}m ${String(s % 60).padStart(2, '0')}s`;
}

function shortLabel(id: string) {
  return id.replace(/_.*/, '').slice(0, 4).toUpperCase();
}

function useElapsed(startedAt: number | null, active: boolean) {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    if (!active) return;
    const id = window.setInterval(() => setNow(Date.now()), 1000);
    return () => window.clearInterval(id);
  }, [active]);
  return startedAt ? (now - startedAt) / 1000 : 0;
}

function LiveScan({
  assessment,
  modules,
  profiles,
}: {
  assessment: AssessmentController;
  modules: ModuleInfo[];
  profiles?: Record<string, string[]>;
}) {
  const { job, payload, phase } = assessment;
  const profile = (job?.profile ?? payload?.profile ?? 'free') as ScanProfile;
  const host = parseTarget(job?.target ?? payload?.target ?? '')?.host ?? job?.target ?? payload?.target ?? '';
  const names = useMemo(() => new Map(modules.map((m) => [m.id, m.name])), [modules]);

  const moduleIds: string[] = job?.modules?.length
    ? job.modules
    : profiles?.[profile]?.length
      ? profiles[profile]
      : profile === 'free'
        ? ['headers', 'cookies']
        : [];

  const tracked = Boolean(job);
  const total = job?.total_modules || moduleIds.length;
  const progress = phase === 'finishing' ? 100 : Math.round(job?.progress ?? 0);
  // The job API reports per-module counts on some deployments and only a
  // stage + percentage on others. Use real counts when present; otherwise
  // light the ring in proportion to the reported progress.
  const hasModuleCounts = typeof job?.modules_completed === 'number' && Boolean(job?.total_modules);
  const completed = hasModuleCounts
    ? Math.min(job?.modules_completed ?? 0, total)
    : Math.min(total, Math.floor((progress / 100) * total));
  const elapsed = useElapsed(assessment.startedAt, phase === 'running');

  // The free check returns in one response, so there is no per-module
  // progress to show. Walk the probe around the ring instead of faking a
  // percentage.
  const [tick, setTick] = useState(0);
  useEffect(() => {
    if (tracked || phase !== 'running') return;
    const id = window.setInterval(() => setTick((t) => t + 1), 900);
    return () => window.clearInterval(id);
  }, [tracked, phase]);

  const currentIndex = tracked
    ? Math.max(
        0,
        job?.current_module && moduleIds.includes(job.current_module) ? moduleIds.indexOf(job.current_module) : completed,
      )
    : tick % Math.max(moduleIds.length, 1);

  const nodes: RingNode[] = moduleIds.map((id, i) => ({
    key: id,
    short: shortLabel(id),
    state:
      phase === 'finishing'
        ? 'done'
        : tracked
          ? i < completed
            ? 'done'
            : i === currentIndex
              ? 'probing'
              : 'idle'
          : i === currentIndex
            ? 'probing'
            : 'idle',
    color: 'var(--brand-400)',
    mark: 'check',
  }));

  const currentId = moduleIds[currentIndex];
  const currentName = hasModuleCounts && currentId ? names.get(currentId) ?? currentId : null;
  const queued = job?.status === 'queued';
  const stage = job?.stage && !/^queued$/i.test(job.stage) ? job.stage : null;

  const headline =
    phase === 'finishing'
      ? 'Report ready. Opening it…'
      : queued
        ? 'Waiting for a scanner slot…'
        : currentName
          ? `Checking ${currentName.toLowerCase()}`
          : stage ?? (tracked ? 'Starting the assessment…' : 'Running the free check…');

  return (
    <div aria-live="polite" aria-busy={phase === 'running'}>
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-line px-5 py-3">
        <span className="min-w-0 truncate font-mono text-[0.8rem] text-ink">{host}</span>
        <span className="text-[0.75rem] text-muted">
          {profileMeta[profile]?.name ?? profile}
          {phase === 'running' && elapsed >= 1 ? `, ${formatDuration(elapsed)} elapsed` : ''}
        </span>
      </div>

      <div className="grid items-center gap-4 p-5 sm:grid-cols-[minmax(0,15rem)_minmax(0,1fr)] sm:gap-6">
        <ModuleRing nodes={nodes} className="mx-auto max-w-[15rem]" />

        <div className="min-w-0">
          <p className="text-[1rem] font-semibold text-ink">{headline}</p>
          {tracked ? (
            <>
              <div className="mt-3 flex items-baseline justify-between text-[0.75rem] text-muted">
                <span>{hasModuleCounts ? `${completed} of ${total} modules` : `${total} modules in this profile`}</span>
                <span className="tabular-nums">{progress}%</span>
              </div>
              <div
                className="mt-1.5 h-1.5 overflow-hidden rounded-full bg-surface-soft"
                role="progressbar"
                aria-valuemin={0}
                aria-valuemax={100}
                aria-valuenow={progress}
                aria-label="Assessment progress"
              >
                <div
                  className="h-full rounded-full bg-brand-500 transition-[width] duration-700 ease-out"
                  style={{ width: `${Math.max(2, progress)}%` }}
                />
              </div>
              <p className="mt-2 text-[0.75rem] leading-5 text-muted">
                {job?.estimated_time_remaining && phase === 'running'
                  ? `About ${formatDuration(job.estimated_time_remaining)} left. `
                  : ''}
                You can leave this page; the assessment keeps running and the report is saved to your account.
              </p>
            </>
          ) : (
            <p className="mt-2 text-[0.8rem] leading-5 text-muted">
              Checking {moduleIds.map((id) => names.get(id)?.toLowerCase() ?? id).join(' and ')}. This usually takes a few seconds.
            </p>
          )}

          {assessment.canCancel && phase === 'running' ? (
            <Button variant="secondary" size="sm" className="mt-4" onClick={assessment.cancel} disabled={assessment.cancelling}>
              {assessment.cancelling ? 'Cancelling…' : 'Cancel assessment'}
            </Button>
          ) : null}
        </div>
      </div>
    </div>
  );
}
