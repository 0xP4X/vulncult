import { useMemo } from 'react';
import { Link } from 'react-router-dom';
import {
  ArrowRight,
  CheckCircle,
  CaretDown,
  Download,
  FileMagnifyingGlass,
  FilePdf,
  Lock,
  ShieldCheck,
  Wrench,
} from '@phosphor-icons/react';
import { api } from '../lib/api';
import type { Check, Run, Severity } from '../lib/types';
import {
  cn,
  downloadJson,
  formatDate,
  formatDuration,
  postureScore,
  targetHostname,
  titleCase,
} from '../lib/utils';
import { Button, ButtonAnchor, ButtonLink } from './ui/Button';
import { Badge, Dot, RiskBadge, SeverityBadge, StatusBadge } from './ui/Badge';
import { PostureScore } from './ui/PostureScore';
import { AssessmentBriefPanel } from './AssessmentBriefPanel';
import { OrchestrationPanel } from './OrchestrationPanel';

const severityOrder: Severity[] = ['critical', 'high', 'medium', 'low', 'info'];
const profileLabels: Record<string, string> = {
  full: 'Full assessment',
  web: 'Web application assessment',
  infrastructure: 'Infrastructure assessment',
  php: 'PHP runtime assessment',
};

function countSeverities(checks: Check[]) {
  const counts: Record<Severity, number> = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    info: 0,
  };
  for (const check of checks) counts[check.severity] += 1;
  return counts;
}

export function ReportView({ run }: { run: Run }) {
  const { summary, checks } = run;
  const fullReport = run.access?.full_report ?? true;
  const upgradeUrl = run.access?.upgrade_url ?? '/pricing#plans';
  const lockedFindings = run.access?.locked_findings ?? 0;
  const findings = useMemo(() => {
    if (summary.findings?.length) return summary.findings;
    return checks.filter((check) => ['fail', 'warn', 'confirmed'].includes(check.status));
  }, [summary.findings, checks]);

  const severityCounts = useMemo(() => {
    if (summary.severity_counts) return summary.severity_counts;
    return countSeverities(findings);
  }, [summary.severity_counts, findings]);

  const severityTotal = severityOrder.reduce((total, severity) => total + severityCounts[severity], 0);
  const counts = summary.counts ?? {
    total: checks.length,
    findings: findings.length,
    affected: checks.filter((check) => ['fail', 'confirmed'].includes(check.status)).length,
    indicators: checks.filter((check) => check.status === 'warn').length,
    passed: checks.filter((check) => check.status === 'pass').length,
    informational: checks.filter((check) => ['info', 'unknown'].includes(check.status)).length,
  };
  const profile = run.profile ? profileLabels[run.profile] ?? run.profile : 'Assessment';
  const score = useMemo(() => postureScore(findings), [findings]);
  const hostname = targetHostname(run.target);
  const duration = formatDuration(run.created_at, run.finished_at);
  const moduleCount = run.modules?.length ?? summary.modules?.length ?? 0;
  const completion = `${profile} completed${duration ? ` in ${duration}` : ''}${
    moduleCount ? ` across ${moduleCount} modules` : ''
  }.`;

  return (
    <div className="overflow-hidden rounded-md border border-line bg-surface shadow-card">
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-line px-5 py-4 sm:px-7">
        <div className="flex min-w-0 items-center gap-3">
          <span className="flex h-10 w-10 shrink-0 items-center justify-center rounded bg-brand-50 text-sm font-bold text-brand-700 ring-1 ring-brand-100 dark:bg-brand-500/10 dark:text-brand-300 dark:ring-brand-500/20">
            {hostname.charAt(0).toUpperCase() || 'V'}
          </span>
          <div className="min-w-0 leading-tight">
            <p className="truncate text-sm font-bold text-ink">{hostname}</p>
            <p className="mt-0.5 text-[0.68rem] font-semibold tracking-[0.04em] text-muted">
              Assessment report
            </p>
          </div>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Badge className="bg-surface-soft text-muted-strong ring-line">
            {counts.findings} {counts.findings === 1 ? 'finding' : 'findings'}
          </Badge>
          <RiskBadge risk={summary.risk} />
        </div>
      </div>

      <div className="border-b border-line px-5 py-6 sm:px-7">
        <div className="flex flex-col gap-5 sm:flex-row sm:items-center">
          <PostureScore score={score} />
          <div className="min-w-0">
            <p className="text-sm font-bold text-ink">Security posture</p>
            <h1 className="mt-1 max-w-2xl font-display text-2xl font-bold tracking-[-0.03em] text-ink sm:text-[1.9rem]">
              {summary.headline}
            </h1>
            <p className="mt-1.5 text-[0.82rem] font-medium text-muted">{completion}</p>
            <p
              className={cn(
                'mt-1.5 inline-flex items-center gap-1 text-[0.72rem] font-semibold',
                fullReport
                  ? 'text-emerald-600 dark:text-emerald-400'
                  : 'text-amber-700 dark:text-amber-300',
              )}
            >
              {fullReport ? <CheckCircle className="h-3.5 w-3.5" /> : <Lock className="h-3.5 w-3.5" />}
              {fullReport ? 'Full report' : 'Preview report'}
            </p>
            <p className="mt-2 break-words text-[0.78rem] font-medium text-muted">
              {run.target}
              <span className="mx-2 text-line-strong">·</span>
              {formatDate(run.created_at)}
              <span className="mx-2 text-line-strong">·</span>
              <span className="font-mono text-[0.72rem]">{run.id}</span>
            </p>
          </div>
        </div>
      </div>

      {!fullReport ? (
        <div className="flex flex-col gap-4 border-b border-line bg-amber-50/60 px-5 py-4 dark:bg-amber-500/[0.06] sm:flex-row sm:items-center sm:justify-between sm:px-7">
          <div className="flex items-start gap-3">
            <span className="flex h-9 w-9 shrink-0 items-center justify-center rounded bg-amber-100 text-amber-700 dark:bg-amber-500/15 dark:text-amber-300">
              <Lock className="h-4 w-4" />
            </span>
            <div>
              <p className="text-[0.84rem] font-bold text-ink">This is a preview report</p>
              <p className="mt-0.5 text-[0.78rem] leading-6 text-muted">
                {lockedFindings > 0
                  ? `${lockedFindings} more ${lockedFindings === 1 ? 'finding is' : 'findings are'} hidden. `
                  : ''}
                Evidence, remediation guidance and PDF/JSON exports require an active subscription.
              </p>
            </div>
          </div>
          <ButtonLink to={upgradeUrl} size="sm" className="shrink-0 self-start sm:self-auto">
            Unlock full report
            <ArrowRight className="h-4 w-4" />
          </ButtonLink>
        </div>
      ) : null}

      <div className="grid grid-cols-2 divide-line border-b border-line sm:grid-cols-4 sm:divide-x">
        {[
          { label: 'Checks run', value: counts.total },
          { label: 'Findings', value: counts.findings },
          { label: 'Affected', value: counts.affected },
          { label: 'Risk level', value: titleCase(summary.risk) },
        ].map((stat) => (
          <div key={stat.label} className="px-5 py-4 sm:px-6">
            <p className="text-[0.66rem] font-bold tracking-[0.04em] text-muted">
              {stat.label}
            </p>
            <p className="mt-1.5 font-display text-2xl font-bold tracking-tight text-ink">
              {stat.value}
            </p>
          </div>
        ))}
      </div>

      <div className="border-b border-line px-5 py-5 sm:px-7">
        <div
          className="flex h-2.5 w-full overflow-hidden rounded bg-surface-soft"
          role="img"
          aria-label={`Severity distribution: ${severityOrder
            .map((severity) => `${severity} ${severityCounts[severity]}`)
            .join(', ')}`}
        >
          {severityOrder.map((severity) => {
            const count = severityCounts[severity];
            if (!count) return null;
            return (
              <span
                key={severity}
                className={cn(
                  'h-full',
                  severity === 'critical' && 'bg-red-500',
                  severity === 'high' && 'bg-orange-500',
                  severity === 'medium' && 'bg-amber-500',
                  severity === 'low' && 'bg-sky-500',
                  severity === 'info' && 'bg-slate-300 dark:bg-slate-600',
                )}
                style={{ width: `${(count / Math.max(severityTotal, 1)) * 100}%` }}
                title={`${severity}: ${count}`}
              />
            );
          })}
          {severityTotal === 0 ? (
            <span className="h-full w-full bg-emerald-500/70" aria-hidden="true" />
          ) : null}
        </div>
        <div className="mt-3 flex flex-wrap gap-x-5 gap-y-2">
          {severityOrder.map((severity) => (
            <span
              key={severity}
              className="flex items-center gap-1.5 text-[0.7rem] font-semibold text-muted"
            >
              <Dot severity={severity} />
              {titleCase(severity)}
              <b className="font-bold text-ink">{severityCounts[severity]}</b>
            </span>
          ))}
        </div>
      </div>

      <AssessmentBriefPanel runId={run.id} enabled={fullReport} />

      {fullReport && run.orchestration ? <OrchestrationPanel plan={run.orchestration} /> : null}

      <section aria-labelledby="report-findings-title" className="border-b border-line">
        <div className="flex items-center justify-between gap-4 px-5 pb-3 pt-5 sm:px-7">
          <h2 id="report-findings-title" className="font-display text-base font-bold text-ink">
            Findings
          </h2>
          <span className="text-[0.7rem] font-semibold text-muted">Sorted by severity</span>
        </div>

        {findings.length ? (
          <div className="divide-y divide-line border-t border-line">
            {findings.map((finding) => (
              <article key={finding.id} className="px-5 py-5 sm:px-7">
                <div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
                  <div className="flex min-w-0 gap-3">
                    <span
                      className={cn(
                        'mt-1 h-9 w-1 shrink-0 rounded-full',
                        finding.severity === 'critical' && 'bg-red-500',
                        finding.severity === 'high' && 'bg-orange-500',
                        finding.severity === 'medium' && 'bg-amber-500',
                        finding.severity === 'low' && 'bg-sky-500',
                        finding.severity === 'info' && 'bg-slate-300 dark:bg-slate-600',
                      )}
                    />
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center gap-2">
                        <SeverityBadge severity={finding.severity} />
                        <span className="text-[0.7rem] font-semibold text-muted">
                          {finding.module_name}
                        </span>
                      </div>
                      <h3 className="mt-2 text-[0.95rem] font-bold text-ink">{finding.title}</h3>
                      <p className="mt-1 text-[0.84rem] leading-6 text-muted">{finding.summary}</p>
                      {finding.recommendation ? (
                        <p className="mt-2.5 flex items-start gap-2 rounded bg-surface-soft px-3 py-2 text-[0.8rem] leading-6 text-muted-strong">
                          <Wrench className="mt-0.5 h-3.5 w-3.5 shrink-0 text-brand-500" />
                          {finding.recommendation}
                        </p>
                      ) : null}
                    </div>
                  </div>
                  <StatusBadge status={finding.status} className="self-start" />
                </div>
              </article>
            ))}
          </div>
        ) : (
          <div className="flex flex-col items-center justify-center gap-2 px-5 py-12 text-center">
            <span className="flex h-12 w-12 items-center justify-center rounded-full bg-emerald-50 text-emerald-600 dark:bg-emerald-500/10 dark:text-emerald-300">
              <CheckCircle className="h-6 w-6" />
            </span>
            <p className="text-sm font-bold text-ink">No findings above informational level</p>
            <p className="max-w-md text-[0.82rem] leading-6 text-muted">
              The selected modules did not identify actionable issues. Review the full check
              list below for evidence and informational results.
            </p>
          </div>
        )}

        {!fullReport ? (
          <div className="border-t border-line bg-surface-soft/60 px-5 py-4 sm:px-7">
            <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
              <div>
                <p className="text-[0.8rem] font-bold text-ink">
                  {lockedFindings > 0
                    ? `${lockedFindings} ${lockedFindings === 1 ? 'finding is' : 'findings are'} hidden`
                    : 'Remediation detail is locked'}
                </p>
                <p className="mt-0.5 text-[0.76rem] leading-6 text-muted">
                  Subscribe to see every finding, evidence record and recommended fix.
                </p>
              </div>
              <ButtonLink to={upgradeUrl} variant="secondary" size="sm" className="shrink-0 self-start">
                See plans
                <ArrowRight className="h-3.5 w-3.5" />
              </ButtonLink>
            </div>
          </div>
        ) : null}
      </section>

      <details className="group" open={!fullReport ? false : undefined}>
        <summary className="flex cursor-pointer list-none items-center justify-between gap-4 px-5 py-4 text-[0.85rem] font-bold text-ink transition hover:bg-surface-soft focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-brand-500/40 sm:px-7 [&::-webkit-details-marker]:hidden">
          <span className="flex items-center gap-2">
            <FileMagnifyingGlass className="h-4 w-4 text-brand-500" />
            {fullReport ? 'All checks and evidence' : 'Checks preview'}
          </span>
          <CaretDown className="h-4 w-4 text-muted transition group-open:rotate-180" />
        </summary>
        <div className="space-y-2.5 border-t border-line px-4 py-4 sm:px-6">
          {checks.length === 0 ? (
            <p className="rounded border border-line bg-surface px-4 py-5 text-[0.82rem] leading-6 text-muted">
              No checks were recorded for this assessment.
            </p>
          ) : null}
          {checks.map((check) => (
            <details
              key={check.id}
              className="group/check rounded-md border border-line bg-canvas/60"
            >
              <summary className="flex cursor-pointer list-none items-center justify-between gap-3 px-4 py-3 transition hover:bg-surface-soft focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-brand-500/40 [&::-webkit-details-marker]:hidden">
                <div className="min-w-0">
                  <p className="truncate text-[0.82rem] font-semibold text-ink">{check.title}</p>
                  <p className="mt-0.5 text-[0.68rem] font-medium tracking-[0.04em] text-muted">
                    {check.module_name} · {check.id}
                  </p>
                </div>
                <div className="flex shrink-0 items-center gap-2">
                  <SeverityBadge severity={check.severity} />
                  <StatusBadge status={check.status} />
                  <CaretDown className="h-4 w-4 text-muted transition group-open/check:rotate-180" />
                </div>
              </summary>
              <div className="border-t border-line px-4 py-3">
                <p className="text-[0.82rem] leading-6 text-muted">{check.summary}</p>
                {check.recommendation ? (
                  <p className="mt-2 text-[0.79rem] leading-6 text-muted-strong">
                    <span className="font-bold text-ink">Next: </span>
                    {check.recommendation}
                  </p>
                ) : null}
                {check.evidence ? (
                  <pre className="mt-3 max-h-72 overflow-auto rounded border border-line bg-surface-soft p-3 text-[0.7rem] leading-5 text-muted-strong">
                    {JSON.stringify(check.evidence, null, 2)}
                  </pre>
                ) : check.locked ? (
                  <p className="mt-3 flex items-center gap-1.5 rounded border border-line bg-surface-soft px-3 py-2 text-[0.72rem] font-semibold text-muted">
                    <Lock className="h-3.5 w-3.5" />
                    Evidence locked
                  </p>
                ) : null}
              </div>
            </details>
          ))}
        </div>
      </details>

      <div className="flex flex-wrap items-center gap-2.5 border-t border-line bg-surface-soft/50 px-5 py-4 sm:px-7">
        {fullReport ? (
          <>
            <Button
              type="button"
              variant="secondary"
              size="sm"
              onClick={() => downloadJson(run, `vulncult-${run.id}.json`)}
            >
              <Download className="h-4 w-4" />
              Download JSON
            </Button>
            <ButtonAnchor
              href={api.runPdfUrl(run.id)}
              variant="secondary"
              size="sm"
            >
              <FilePdf className="h-4 w-4" />
              Download PDF
            </ButtonAnchor>
          </>
        ) : (
          <ButtonLink to={upgradeUrl} variant="secondary" size="sm">
            <Lock className="h-3.5 w-3.5" />
            PDF and exports locked
          </ButtonLink>
        )}
        <Link
          to="/history"
          className="inline-flex h-9 items-center justify-center rounded px-3.5 text-[0.8rem] font-semibold text-muted-strong transition hover:bg-black/5 hover:text-ink focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand-400 focus-visible:ring-offset-2 focus-visible:ring-offset-canvas dark:hover:bg-white/5"
        >
          Back to scan history
        </Link>
        <span className="ml-auto hidden items-center gap-1.5 text-[0.7rem] font-semibold text-muted sm:flex">
          <ShieldCheck className="h-3.5 w-3.5 text-emerald-500" />
          Bounded assessment
        </span>
      </div>
    </div>
  );
}
