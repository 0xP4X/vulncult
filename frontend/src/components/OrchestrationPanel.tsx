import {
  ArrowRight,
  CheckCircle,
  Clock,
  Info,
  Path,
  ShieldCheck,
  WarningCircle,
} from '@phosphor-icons/react';
import type { Orchestration } from '../lib/types';
import { cn } from '../lib/utils';
import { SeverityBadge } from './ui/Badge';

const stageStyles = {
  complete: 'border-emerald-200 bg-emerald-50 text-emerald-700 dark:border-emerald-500/25 dark:bg-emerald-500/10 dark:text-emerald-300',
  attention: 'border-amber-200 bg-amber-50 text-amber-800 dark:border-amber-500/25 dark:bg-amber-500/10 dark:text-amber-300',
  pending: 'border-line bg-surface-soft text-muted',
};

export function OrchestrationPanel({ plan }: { plan?: Orchestration }) {
  if (!plan) return null;

  return (
    <section className="border-b border-line px-5 py-6 sm:px-7" aria-labelledby="orchestration-title">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="flex gap-3">
          <span className="flex h-10 w-10 shrink-0 items-center justify-center rounded bg-brand-50 text-brand-600 dark:bg-white/5 dark:text-brand-300">
            <Path className="h-5 w-5" aria-hidden="true" />
          </span>
          <div>
            <div className="flex flex-wrap items-center gap-2">
              <h2 id="orchestration-title" className="font-display text-lg font-bold tracking-tight text-ink">
                Orchestration plan
              </h2>
              <span className="rounded border border-brand-200 bg-brand-50 px-2 py-0.5 text-[0.6rem] font-bold tracking-[0.04em] text-brand-700 dark:border-brand-500/25 dark:bg-brand-500/10 dark:text-brand-300">
                Deterministic
              </span>
            </div>
            <p className="mt-1 max-w-2xl text-[0.82rem] leading-6 text-muted">
              {plan.summary.decision}
            </p>
          </div>
        </div>
        <span className="text-[0.68rem] font-medium text-muted">Plan v{plan.version}</span>
      </div>

      <div className="mt-5 grid gap-3 sm:grid-cols-3">
        {[
          {
            label: 'Assessment coverage',
            value: `${plan.coverage.percent}%`,
            detail:
              plan.coverage.required_checks == null
                ? `${plan.coverage.requested_modules.length} requested modules`
                : `${plan.coverage.completed_checks} of ${plan.coverage.required_checks} required checks`,
          },
          {
            label: 'Failed checks',
            value: String(plan.summary.failed),
            detail: `${plan.summary.checks} checks recorded`,
          },
          {
            label: 'Ranked actions',
            value: String(plan.summary.ranked_actions),
            detail: 'Ordered by severity and evidence status',
          },
        ].map((stat) => (
          <div key={stat.label} className="rounded border border-line bg-canvas/60 p-3.5">
            <p className="text-[0.62rem] font-bold tracking-[0.04em] text-muted">
              {stat.label}
            </p>
            <p className="mt-1 font-display text-xl font-bold tracking-tight text-ink">{stat.value}</p>
            <p className="mt-0.5 text-[0.7rem] leading-5 text-muted">{stat.detail}</p>
          </div>
        ))}
      </div>

      <div className="mt-4 grid gap-2 sm:grid-cols-4">
        {plan.stages.map((stage, index) => (
          <div key={stage.id} className="flex items-start gap-2">
            <span
              className={cn(
                'mt-0.5 flex h-5 w-5 shrink-0 items-center justify-center rounded-full border text-[0.6rem] font-bold',
                stageStyles[stage.state],
              )}
              aria-hidden="true"
            >
              {stage.state === 'complete' ? <CheckCircle className="h-3.5 w-3.5" weight="fill" /> : index + 1}
            </span>
            <div>
              <p className="text-[0.72rem] font-bold text-ink">{stage.label}</p>
              <p className="mt-0.5 text-[0.66rem] leading-4 text-muted">{stage.detail}</p>
            </div>
          </div>
        ))}
      </div>

      <div className="mt-6">
        <div className="flex items-center justify-between gap-3">
          <h3 className="text-[0.82rem] font-bold text-ink">Top remediation actions</h3>
          <span className="text-[0.68rem] font-semibold text-muted">Highest priority first</span>
        </div>
        {plan.next_actions.length ? (
          <ol className="mt-2.5 space-y-2">
            {plan.next_actions.slice(0, 4).map((action, index) => (
              <li
                key={action.check_id}
                className="flex flex-col gap-2 rounded border border-line bg-canvas/50 px-3.5 py-3 sm:flex-row sm:items-start sm:justify-between"
              >
                <div className="flex min-w-0 gap-3">
                  <span className="mt-0.5 font-mono text-[0.68rem] font-bold text-muted">
                    {String(index + 1).padStart(2, '0')}
                  </span>
                  <div className="min-w-0">
                    <div className="flex flex-wrap items-center gap-2">
                      <SeverityBadge severity={action.severity} />
                      <span className="rounded bg-surface-soft px-1.5 py-0.5 text-[0.6rem] font-bold tracking-[0.04em] text-muted">
                        {action.priority} · {action.confidence} confidence
                      </span>
                    </div>
                    <p className="mt-1.5 text-[0.82rem] font-semibold text-ink">{action.title}</p>
                    <p className="mt-0.5 text-[0.75rem] leading-5 text-muted">
                      {action.remediation || action.summary}
                    </p>
                  </div>
                </div>
                <span className="shrink-0 self-start font-mono text-[0.6rem] text-muted" title={action.evidence_digest}>
                  {action.evidence_digest.slice(0, 10)}
                </span>
              </li>
            ))}
          </ol>
        ) : (
          <p className="mt-2.5 flex items-start gap-2 rounded border border-line bg-canvas/50 px-3.5 py-3 text-[0.78rem] leading-6 text-muted">
            <CheckCircle className="mt-0.5 h-4 w-4 shrink-0 text-emerald-500" aria-hidden="true" />
            No actionable findings were recorded. Review coverage and skipped checks before treating
            this as complete.
          </p>
        )}
      </div>

      {plan.coverage.missing_modules.length ? (
        <details className="group mt-4 rounded border border-line bg-canvas/50 px-3.5 py-3">
          <summary className="flex cursor-pointer list-none items-center justify-between gap-3 text-[0.78rem] font-semibold text-ink [&::-webkit-details-marker]:hidden">
            <span className="flex items-center gap-2">
              <WarningCircle className="h-4 w-4 text-amber-500" aria-hidden="true" />
              {plan.coverage.missing_modules.length} catalog modules were not requested
            </span>
            <ArrowRight className="h-3.5 w-3.5 text-muted transition group-open:rotate-90" aria-hidden="true" />
          </summary>
          <div className="mt-2.5 flex flex-wrap gap-1.5">
            {plan.coverage.missing_modules.map((module) => (
              <span
                key={module.id}
                className="rounded border border-line bg-surface px-2 py-1 text-[0.68rem] font-medium text-muted"
                title={module.reason}
              >
                {module.name}
              </span>
            ))}
          </div>
        </details>
      ) : null}

      <div className="mt-4 flex flex-col gap-2 rounded border border-line bg-surface-soft/60 px-3.5 py-3 text-[0.7rem] leading-5 text-muted sm:flex-row sm:items-center sm:justify-between">
        <span className="flex items-start gap-2">
          <Info className="mt-0.5 h-3.5 w-3.5 shrink-0 text-brand-500" aria-hidden="true" />
          Evidence manifest SHA-256{' '}
          <code className="break-all font-mono text-[0.65rem] text-muted-strong">
            {plan.evidence.manifest_digest}
          </code>
        </span>
        <span className="flex shrink-0 items-center gap-1.5 font-semibold">
          <ShieldCheck className="h-3.5 w-3.5 text-emerald-500" aria-hidden="true" />
          Human review required
          <Clock className="ml-1 h-3 w-3" aria-hidden="true" />
        </span>
      </div>
      <p className="mt-2 text-[0.66rem] leading-5 text-muted">
        {plan.model_layer.note}
      </p>
    </section>
  );
}
