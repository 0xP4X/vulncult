import { useEffect, useMemo, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { api } from '../lib/api';
import type { ModuleInfo, ScanProfile } from '../lib/types';
import { useAssessment, type AssessmentController } from '../lib/useAssessment';
import { asSentence, cn } from '../lib/utils';
import { ScanForm, profileMeta, parseTarget } from './ScanForm';
import { DashboardIcon, type DashboardIconName } from './account/DashboardIcon';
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

function useElapsed(startedAt: number | null, active: boolean) {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    if (!active) return;
    const id = window.setInterval(() => setNow(Date.now()), 1000);
    return () => window.clearInterval(id);
  }, [active]);
  return startedAt ? (now - startedAt) / 1000 : 0;
}

const AREA_ICON: Record<string, DashboardIconName> = {
  Web: 'Globe',
  Transport: 'LockKey',
  Exposure: 'FileMagnifyingGlass',
  Network: 'PlugsConnected',
  Active: 'Target',
  Edge: 'ShieldCheck',
  Email: 'EnvelopeSimple',
  Runtime: 'Bug',
  'AI code': 'Fingerprint',
};

const STEPS = ['Scope check', 'Running checks', 'Saving report', 'Report ready'] as const;

function stepFor(stage: string, phase: AssessmentController['phase'], tracked: boolean) {
  if (phase === 'finishing') return 3;
  if (!tracked) return 1;
  if (/saving/i.test(stage)) return 2;
  if (/running|checking/i.test(stage)) return 1;
  return 0;
}

interface Area {
  name: string;
  total: number;
  done: number;
  running: boolean;
}

/** Live view of a running assessment: what is happening, how far along, and per-area progress. */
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
  const catalog = useMemo(() => new Map(modules.map((m) => [m.id, m])), [modules]);
  const tracked = Boolean(job);
  const finishing = phase === 'finishing';

  const moduleIds: string[] = job?.modules?.length
    ? job.modules
    : profiles?.[profile]?.length
      ? profiles[profile]
      : profile === 'free'
        ? ['headers', 'cookies']
        : [];
  const done = new Set(finishing ? moduleIds : job?.completed_modules ?? []);
  const current = finishing ? '' : job?.current_module ?? '';
  const progress = finishing ? 100 : Math.round(job?.progress ?? 0);
  const elapsed = useElapsed(assessment.startedAt, phase === 'running');
  const queued = job?.status === 'queued' || /waiting/i.test(job?.stage ?? '');
  const step = stepFor(job?.stage ?? '', phase, tracked);

  // Group modules into areas, in the order the catalog lists them.
  const areas: Area[] = [];
  const byName = new Map<string, Area>();
  for (const id of moduleIds) {
    const name = catalog.get(id)?.category ?? 'Checks';
    let area = byName.get(name);
    if (!area) {
      area = { name, total: 0, done: 0, running: false };
      byName.set(name, area);
      areas.push(area);
    }
    area.total += 1;
    if (done.has(id)) area.done += 1;
    if (id === current) area.running = true;
  }

  const currentName = current ? catalog.get(current)?.name ?? current : '';
  const headline = finishing
    ? 'Report ready. Opening it…'
    : !tracked
      ? 'Running the free check'
      : queued
        ? 'Waiting for a free scanner…'
        : currentName
          ? `Checking ${currentName}`
          : job?.stage && !/^queued$/i.test(job.stage)
            ? job.stage
            : 'Starting the assessment…';

  return (
    <div aria-live="polite" aria-busy={phase === 'running'}>
      {/* Header: target, overall progress and the one action */}
      <div className="flex flex-wrap items-center gap-4 border-b border-line p-5">
        <ProgressDial value={tracked ? progress : null} done={finishing} />
        <div className="min-w-0 flex-1">
          <p className="truncate font-mono text-[0.95rem] font-semibold text-ink">{host}</p>
          <p className="mt-0.5 truncate text-[0.82rem] text-muted-strong">{headline}</p>
          <p className="mt-0.5 text-[0.74rem] text-muted">
            {profileMeta[profile]?.name ?? profile}
            {phase === 'running' && elapsed >= 1 ? ` · ${formatDuration(elapsed)} elapsed` : ''}
            {job?.estimated_time_remaining && phase === 'running' ? ` · about ${formatDuration(job.estimated_time_remaining)} left` : ''}
          </p>
        </div>
        {assessment.canCancel && phase === 'running' ? (
          <Button variant="secondary" size="sm" onClick={assessment.cancel} disabled={assessment.cancelling}>
            {assessment.cancelling ? 'Cancelling…' : 'Cancel'}
          </Button>
        ) : null}
      </div>

      {/* Stage track */}
      <ol className="grid grid-cols-4 border-b border-line text-[0.72rem]" aria-label="Assessment stages">
        {STEPS.map((label, i) => {
          const state = i < step ? 'done' : i === step ? 'active' : 'todo';
          return (
            <li
              key={label}
              aria-current={state === 'active' ? 'step' : undefined}
              className={cn(
                'relative flex items-center justify-center gap-1.5 px-2 py-2.5 text-center',
                state === 'todo' && 'text-muted',
                state === 'active' && 'font-semibold text-ink',
                state === 'done' && 'text-muted-strong',
              )}
            >
              <span
                className={cn(
                  'flex size-4 shrink-0 items-center justify-center rounded-full border text-[0.6rem]',
                  state === 'done' && 'border-transparent bg-[var(--status-pass)] text-white',
                  state === 'active' && 'border-brand-500 text-brand-600 dark:border-brand-400 dark:text-brand-300',
                  state === 'todo' && 'border-line-strong',
                )}
                aria-hidden="true"
              >
                {state === 'done' ? '✓' : state === 'active' ? <span className="size-1.5 animate-pulse rounded-full bg-current" /> : null}
              </span>
              <span className="hidden truncate sm:inline">{label}</span>
              <span className="truncate sm:hidden">{label.split(' ')[0]}</span>
              <span
                className={cn(
                  'absolute inset-x-0 bottom-0 h-0.5',
                  state === 'done' && 'bg-[var(--status-pass)]',
                  state === 'active' && 'bg-brand-500 dark:bg-brand-400',
                )}
                aria-hidden="true"
              />
            </li>
          );
        })}
      </ol>

      {/* What is being checked, by area */}
      <div className="p-5">
        <p className="text-[0.72rem] font-semibold uppercase tracking-[0.06em] text-muted">What we are checking</p>
        <ul className="mt-3 grid gap-x-6 gap-y-2.5 sm:grid-cols-2">
          {areas.map((area) => {
            const complete = area.total > 0 && area.done >= area.total;
            const pct = area.total ? Math.round((area.done / area.total) * 100) : 0;
            return (
              <li key={area.name} className="flex items-center gap-3">
                <span
                  className={cn(
                    'flex size-7 shrink-0 items-center justify-center rounded-sm',
                    complete
                      ? 'bg-[color-mix(in_srgb,var(--status-pass)_14%,transparent)] text-[var(--status-pass)]'
                      : area.running
                        ? 'bg-brand-50 text-brand-600 dark:bg-brand-400/15 dark:text-brand-300'
                        : 'bg-surface-soft text-muted',
                  )}
                  aria-hidden="true"
                >
                  <DashboardIcon name={complete ? 'CheckCircle' : AREA_ICON[area.name] ?? 'Scan'} className="h-4 w-4" />
                </span>
                <div className="min-w-0 flex-1">
                  <div className="flex items-baseline justify-between gap-2 text-[0.8rem]">
                    <span className={cn('truncate', area.running ? 'font-semibold text-ink' : 'text-muted-strong')}>{area.name}</span>
                    <span className="shrink-0 tabular-nums text-[0.72rem] text-muted">
                      {tracked ? (complete ? 'Done' : area.running ? 'Checking' : area.done ? `${area.done}/${area.total}` : 'Waiting') : 'Checking'}
                    </span>
                  </div>
                  <div className="mt-1 h-1 overflow-hidden rounded-full bg-surface-soft">
                    <div
                      className={cn(
                        'h-full rounded-full transition-[width] duration-700 ease-out',
                        complete ? 'bg-[var(--status-pass)]' : 'bg-brand-500 dark:bg-brand-400',
                        !tracked && 'w-1/3 animate-[scan-slide_1.4s_ease-in-out_infinite]',
                      )}
                      style={tracked ? { width: `${Math.max(area.running ? 8 : 0, pct)}%` } : undefined}
                    />
                  </div>
                </div>
              </li>
            );
          })}
        </ul>
        <p className="mt-5 border-t border-line pt-3 text-[0.74rem] leading-5 text-muted">
          {tracked
            ? 'You can leave this page. The assessment keeps running and the report is saved to your account.'
            : 'The free check takes a few seconds. The report opens as soon as it is ready.'}
        </p>
      </div>
    </div>
  );
}

/** Overall progress as a small dial; an indeterminate spinner when there is no percentage. */
function ProgressDial({ value, done }: { value: number | null; done: boolean }) {
  const r = 22;
  const c = 2 * Math.PI * r;
  const pct = done ? 100 : value ?? 0;
  return (
    <div className="relative size-14 shrink-0" role="progressbar" aria-valuemin={0} aria-valuemax={100} aria-valuenow={value ?? undefined} aria-label="Assessment progress">
      <svg viewBox="0 0 56 56" className={cn('size-14 -rotate-90', value === null && !done && 'animate-spin [animation-duration:1.4s]')}>
        <circle cx="28" cy="28" r={r} fill="none" strokeWidth="4" className="stroke-[var(--surface-soft)]" />
        <circle
          cx="28"
          cy="28"
          r={r}
          fill="none"
          strokeWidth="4"
          strokeLinecap="round"
          className={cn('transition-[stroke-dashoffset] duration-700 ease-out', done ? 'stroke-[var(--status-pass)]' : 'stroke-[var(--brand-500)] dark:stroke-[var(--brand-400)]')}
          strokeDasharray={c}
          strokeDashoffset={value === null && !done ? c * 0.72 : c * (1 - pct / 100)}
        />
      </svg>
      {value !== null || done ? (
        <span className="absolute inset-0 flex items-center justify-center text-[0.78rem] font-semibold tabular-nums text-ink">{pct}%</span>
      ) : null}
    </div>
  );
}
