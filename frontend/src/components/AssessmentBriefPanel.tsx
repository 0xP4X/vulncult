import { useQuery } from '@tanstack/react-query';
import { Link } from 'react-router-dom';
import {
  ArrowRight,
  CheckCircle,
  ClipboardText,
  Info,
  ShieldCheck,
} from '@phosphor-icons/react';
import { api } from '../lib/api';
import type { AssessmentBrief } from '../lib/types';
import { Badge, SeverityBadge } from './ui/Badge';

function BriefBody({ brief }: { brief: AssessmentBrief }) {
  return (
    <>
      <p className="mt-4 max-w-4xl text-[0.86rem] leading-7 text-muted-strong">
        {brief.executive_summary}
      </p>

      <div className="mt-5 grid gap-4 lg:grid-cols-[1.15fr_0.85fr]">
        <div>
          <div className="flex items-center justify-between gap-3">
            <h3 className="text-[0.82rem] font-bold text-ink">Priority review items</h3>
            <span className="text-[0.68rem] font-semibold text-muted">
              {brief.priority_actions.length} ranked
            </span>
          </div>
          {brief.priority_actions.length ? (
            <ol className="mt-2.5 space-y-2">
              {brief.priority_actions.slice(0, 3).map((action, index) => (
                <li
                  key={action.check_id}
                  className="rounded border border-line bg-surface px-3.5 py-3"
                >
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-mono text-[0.65rem] font-bold text-muted">
                      {String(index + 1).padStart(2, '0')}
                    </span>
                    <SeverityBadge severity={action.severity} />
                    <span className="rounded bg-surface-soft px-1.5 py-0.5 text-[0.6rem] font-bold tracking-[0.04em] text-muted">
                      {action.priority} · {action.confidence} confidence
                    </span>
                    <span className="text-[0.66rem] font-semibold text-muted">
                      {action.module_name}
                    </span>
                  </div>
                  <p className="mt-1.5 text-[0.84rem] font-semibold text-ink">{action.title}</p>
                  <p className="mt-1 text-[0.76rem] leading-6 text-muted">{action.why}</p>
                  <p className="mt-1.5 flex items-start gap-1.5 text-[0.74rem] leading-5 text-muted-strong">
                    <CheckCircle
                      className="mt-0.5 h-3.5 w-3.5 shrink-0 text-emerald-500"
                      weight="fill"
                      aria-hidden="true"
                    />
                    {action.verification}
                  </p>
                </li>
              ))}
            </ol>
          ) : (
            <p className="mt-2.5 flex items-start gap-2 rounded border border-line bg-surface px-3.5 py-3 text-[0.78rem] leading-6 text-muted">
              <CheckCircle
                className="mt-0.5 h-4 w-4 shrink-0 text-emerald-500"
                aria-hidden="true"
              />
              No actionable findings were recorded. Confirm coverage before closing the assessment.
            </p>
          )}
        </div>

        <div className="rounded border border-line bg-surface p-4">
          <h3 className="text-[0.82rem] font-bold text-ink">Verification plan</h3>
          <p className="mt-1 text-[0.72rem] leading-5 text-muted">
            Re-run the same modules after remediation and compare the new report.
          </p>
          <div className="mt-3 space-y-2.5">
            {brief.verification_plan.slice(0, 3).map((item) => (
              <div key={item.check_id} className="flex items-start gap-2">
                <span className="mt-0.5 flex h-4 w-4 shrink-0 items-center justify-center rounded-full bg-brand-50 text-[0.56rem] font-bold text-brand-600 dark:bg-brand-500/10 dark:text-brand-300">
                  {item.check_id.slice(0, 1).toUpperCase()}
                </span>
                <div>
                  <p className="text-[0.73rem] font-semibold text-ink">{item.title}</p>
                  <p className="mt-0.5 text-[0.69rem] leading-5 text-muted">{item.verify}</p>
                </div>
              </div>
            ))}
            {brief.verification_plan.length === 0 ? (
              <p className="text-[0.73rem] leading-5 text-muted">
                Re-run the requested profile and confirm coverage remains complete.
              </p>
            ) : null}
          </div>
          <div className="mt-4 grid grid-cols-3 gap-2 border-t border-line pt-3">
            <div>
              <p className="text-[0.58rem] font-bold tracking-[0.04em] text-muted">
                Requested coverage
              </p>
              <p className="mt-0.5 font-display text-lg font-bold text-ink">
                {brief.coverage.percent}%
              </p>
            </div>
            <div>
              <p className="text-[0.58rem] font-bold tracking-[0.04em] text-muted">
                Skipped checks
              </p>
              <p className="mt-0.5 font-display text-lg font-bold text-ink">
                {brief.coverage.skipped_checks.length}
              </p>
            </div>
            <div>
              <p className="text-[0.58rem] font-bold tracking-[0.04em] text-muted">
                Not in profile
              </p>
              <p className="mt-0.5 font-display text-lg font-bold text-ink">
                {brief.coverage.missing_modules.length}
              </p>
            </div>
          </div>
        </div>
      </div>

      <div className="mt-4 flex flex-col gap-3 rounded border border-line bg-surface-soft/60 px-3.5 py-3 text-[0.7rem] leading-5 text-muted sm:flex-row sm:items-center sm:justify-between">
        <span className="flex items-start gap-2">
          <ShieldCheck
            className="mt-0.5 h-3.5 w-3.5 shrink-0 text-emerald-500"
            aria-hidden="true"
          />
          <span>
            Evidence-bound and human-reviewed. Manifest SHA-256{' '}
            <code
              className="break-all font-mono text-[0.65rem] text-muted-strong"
              title={brief.evidence.manifest_digest}
            >
              {brief.evidence.manifest_digest.slice(0, 24)}…
            </code>
          </span>
        </span>
        <Link
          to="/docs/06-AI-AND-MCP.md"
          className="inline-flex shrink-0 items-center gap-1.5 font-semibold text-brand-600 transition hover:text-brand-700 dark:text-brand-400"
        >
          Use this report in Claude Code
          <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
        </Link>
      </div>
      <p className="mt-2 flex items-start gap-1.5 text-[0.66rem] leading-5 text-muted">
        <Info className="mt-0.5 h-3 w-3 shrink-0 text-brand-500" aria-hidden="true" />
        {brief.guardrails[0]} {brief.guardrails[1]}
      </p>
    </>
  );
}

export function AssessmentBriefPanel({
  runId,
  enabled,
}: {
  runId: string;
  enabled: boolean;
}) {
  const brief = useQuery({
    queryKey: ['assessment-brief', runId],
    queryFn: () => api.assessmentBrief(runId),
    enabled,
    retry: false,
    staleTime: 60_000,
  });

  if (!enabled) return null;

  return (
    <section
      className="border-b border-line bg-canvas/40 px-5 py-6 sm:px-7"
      aria-labelledby="assessment-brief-title"
    >
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="flex gap-3">
          <span className="flex h-10 w-10 shrink-0 items-center justify-center rounded bg-brand-50 text-brand-600 dark:bg-white/5 dark:text-brand-300">
            <ClipboardText className="h-5 w-5" aria-hidden="true" />
          </span>
          <div>
            <div className="flex flex-wrap items-center gap-2">
              <h2
                id="assessment-brief-title"
                className="font-display text-lg font-bold tracking-tight text-ink"
              >
                Assessment brief
              </h2>
              <Badge className="bg-brand-50 text-brand-700 ring-brand-200 dark:bg-brand-500/10 dark:text-brand-300 dark:ring-brand-500/25">
                Evidence-grounded
              </Badge>
              <Badge className="bg-surface-soft text-muted-strong ring-line">Deterministic</Badge>
            </div>
            <p className="mt-1 max-w-2xl text-[0.8rem] leading-6 text-muted">
              A review-ready summary built only from the recorded checks, coverage and evidence
              digests.
            </p>
          </div>
        </div>
      </div>

      {brief.isLoading ? (
        <div className="mt-5 space-y-3" aria-label="Loading assessment brief">
          <div className="h-4 w-full animate-pulse rounded bg-surface-soft" />
          <div className="h-4 w-10/12 animate-pulse rounded bg-surface-soft" />
          <div className="h-24 animate-pulse rounded border border-line bg-surface" />
        </div>
      ) : brief.isError || !brief.data ? (
        <p
          role="status"
          className="mt-5 rounded border border-line bg-surface px-3.5 py-3 text-[0.78rem] leading-6 text-muted"
        >
          The assessment brief could not be loaded. The findings and evidence below are still
          complete and valid.
        </p>
      ) : (
        <BriefBody brief={brief.data} />
      )}
    </section>
  );
}
