import { CaretDown, CheckCircle } from '@phosphor-icons/react';
import { useMemo, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Spinner } from './ui/Spinner';
import { Link } from 'react-router-dom';
import { api } from '../lib/api';
import type { Check, Run, Severity } from '../lib/types';
import {
  cn,
  downloadJson,
  formatDate,
  formatDuration,
  postureLabel,
  targetHostname,
  titleCase,
  weightedPostureScore,
} from '../lib/utils';
import { Button, ButtonAnchor, ButtonLink } from './ui/Button';
import { Badge, Dot, RiskBadge, SeverityBadge, StatusBadge } from './ui/Badge';
import { PostureScore } from './ui/PostureScore';
import { AssessmentBriefPanel } from './AssessmentBriefPanel';
import { profileMeta } from './ScanForm';
import { CopyButton } from './ui/CopyButton';
import { Notice } from './ui/Notice';
import { PostureDial } from './graphics/PostureDial';
import { ModuleResults } from './report/ModuleResults';
import { KnownVulnerabilities } from './report/KnownVulnerabilities';

const severityOrder: Severity[] = ['critical', 'high', 'medium', 'low', 'info'];

const severityTone: Record<Severity, string> = {
  critical: 'var(--severity-critical)',
  high: 'var(--severity-high)',
  medium: 'var(--severity-medium)',
  low: 'var(--severity-low)',
  info: 'var(--severity-info)',
};

const profileLabels: Record<string, string> = Object.fromEntries(
  Object.entries(profileMeta).map(([key, meta]) => [key, meta.name]),
);

type TabKey = 'overview' | 'findings' | 'checks' | 'actions' | 'compliance';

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

  const [tab, setTab] = useState<TabKey>('overview');

  const findings = useMemo(() => {
    if (summary.findings?.length) return summary.findings;
    return checks.filter((check) => ['fail', 'warn', 'confirmed'].includes(check.status));
  }, [summary.findings, checks]);

  const severityCounts = useMemo(() => {
    if (summary.severity_counts) return summary.severity_counts;
    return countSeverities(findings);
  }, [summary.severity_counts, findings]);

  const counts = summary.counts ?? {
    total: checks.length,
    findings: findings.length,
    affected: checks.filter((check) => ['fail', 'confirmed'].includes(check.status)).length,
    indicators: checks.filter((check) => check.status === 'warn').length,
    passed: checks.filter((check) => check.status === 'pass').length,
    informational: checks.filter((check) => ['info', 'unknown'].includes(check.status)).length,
  };
  const profile = run.profile ? profileLabels[run.profile] ?? run.profile : 'Assessment';
  // Prefer the server's evidence-based grade; older API responses fall back to the local formula.
  const serverPosture = summary.posture;
  const fallbackScore = useMemo(() => weightedPostureScore(findings), [findings]);
  const score = serverPosture ? serverPosture.score : fallbackScore;
  const hostname = targetHostname(run.target);
  const duration = formatDuration(run.created_at, run.finished_at);
  const modules = run.modules?.length ? run.modules : summary.modules ?? [];
  const actionable = findings.length;
  const actionsCount =
    run.orchestration?.next_actions.length ?? Math.min(actionable, 4);

  const tabs: Array<{ key: TabKey; label: string; count?: number }> = [
    { key: 'overview', label: 'Overview' },
    { key: 'findings', label: 'Findings', count: findings.length },
    { key: 'checks', label: 'Checks', count: checks.length },
    ...(fullReport
      ? [
          { key: 'actions' as TabKey, label: 'Remediation', count: actionsCount },
          { key: 'compliance' as TabKey, label: 'Compliance' },
        ]
      : []),
  ];

  const posture = serverPosture ? serverPosture.label : postureLabel(fallbackScore);
  const grade = serverPosture
    ? serverPosture.grade ?? ''
    : fallbackScore >= 90 ? 'A' : fallbackScore >= 75 ? 'B' : fallbackScore >= 60 ? 'C' : fallbackScore >= 40 ? 'D' : 'F';
  const tiles: { key: string; label: string; count: number; color: string }[] = serverPosture
    ? [
        ...(['critical', 'high', 'medium', 'low'] as const).map((sev) => ({
          key: sev,
          label: sev,
          count: serverPosture.exposures.by_severity[sev] ?? 0,
          color: severityTone[sev],
        })),
        { key: 'hardening', label: 'hardening', count: serverPosture.hardening.count, color: 'var(--brand-500)' },
      ]
    : severityOrder.map((sev) => ({ key: sev, label: sev, count: severityCounts[sev] ?? 0, color: severityTone[sev] }));

  return (
    <div className="overflow-hidden rounded-md border border-line bg-surface shadow-card">
      {/* Identity */}
      <div className="flex flex-col gap-3 border-b border-line px-5 py-4 sm:px-7 lg:flex-row lg:items-center lg:justify-between">
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-2">
            <h1 className="truncate font-mono text-[1.1rem] font-semibold text-ink">{hostname}</h1>
            <RiskBadge risk={summary.risk} />
            {!fullReport ? <Badge className="bg-surface-soft text-muted-strong ring-line">Preview</Badge> : null}
          </div>
          <p className="mt-1 text-[0.78rem] text-muted">
            {profile}, completed {formatDate(run.created_at)}
            {duration ? ` in ${duration}` : ''}
          </p>
        </div>
        <div className="flex items-center gap-2 text-[0.74rem] text-muted">
          <span>Report</span>
          <code className="rounded-sm bg-surface-soft px-1.5 py-0.5 font-mono text-[0.72rem] text-ink">{run.id}</code>
          <CopyButton text={run.id} label="Copy ID" />
        </div>
      </div>

      {/* Verdict */}
      <div className="grid gap-6 border-b border-line px-5 py-6 sm:px-7 lg:grid-cols-[auto_minmax(0,1fr)] lg:items-center">
        <PostureDial score={score} grade={grade} label={posture} />
        <div className="min-w-0">
          <p className="text-[0.75rem] font-medium text-muted">Posture: {posture}</p>
          <p className="mt-1 max-w-3xl text-[1.05rem] font-semibold leading-snug text-ink">
            {serverPosture?.headline ?? summary.headline}
          </p>
          <p className="mt-1.5 text-[0.78rem] text-muted">
            {serverPosture && !serverPosture.complete
              ? serverPosture.incomplete_reason
              : serverPosture
                ? `${counts.total} checks across ${modules.length} ${modules.length === 1 ? 'module' : 'modules'}: ${serverPosture.exposures.count} ${serverPosture.exposures.count === 1 ? 'exposure' : 'exposures'}, ${serverPosture.hardening.count} hardening ${serverPosture.hardening.count === 1 ? 'gap' : 'gaps'}. Hardening gaps can lower the score by at most ${serverPosture.hardening.cap} points.`
                : `${counts.total} checks across ${modules.length} ${modules.length === 1 ? 'module' : 'modules'}, ${actionable} ${actionable === 1 ? 'needs' : 'need'} attention.`}
          </p>
          <ul className="mt-4 grid grid-cols-5 gap-1.5" aria-label={serverPosture ? 'Exposures by severity and hardening gaps' : 'Findings by severity'}>
            {tiles.map(({ key, label, count, color }) => {
              const severity = label;
              return (
                <li
                  key={key}
                  className="rounded-sm border border-line px-2.5 py-2"
                  style={
                    count
                      ? { borderColor: `color-mix(in srgb, ${color} 40%, var(--line))`, background: `color-mix(in srgb, ${color} 8%, var(--surface))` }
                      : undefined
                  }
                >
                  <span className="flex items-center gap-1.5 text-[0.7rem] capitalize text-muted">
                    <span className="size-1.5 rounded-full" style={{ background: count ? color : 'var(--line-strong)' }} aria-hidden="true" />
                    {severity}
                  </span>
                  <span className={cn('mt-1 block text-[1.15rem] font-semibold leading-none tabular-nums', count ? 'text-ink' : 'text-muted/60')}>
                    {count}
                  </span>
                </li>
              );
            })}
          </ul>
        </div>
      </div>

      {/* Module results */}
      {checks.length ? (
        <div className="border-b border-line px-5 py-6 sm:px-7">
          <ModuleResults checks={checks} moduleIds={modules} onShowFindings={() => setTab('findings')} />
        </div>
      ) : null}

      {checks.some((c) => c.id.startsWith('vuln_')) ? (
        <div className="border-b border-line px-5 py-6 sm:px-7">
          <KnownVulnerabilities checks={checks} posture={serverPosture} />
        </div>
      ) : null}

      {!fullReport ? (
        <div className="border-b border-line px-5 py-4 sm:px-7">
          <Notice
            tone="info"
            title={
              lockedFindings > 0
                ? `${lockedFindings} more ${lockedFindings === 1 ? 'finding is' : 'findings are'} in this report`
                : 'This is a preview report'
            }
            action={
              <ButtonLink to={upgradeUrl} size="sm">
                Unlock full report
              </ButtonLink>
            }
          >
            Evidence, remediation steps and exports are part of Business.
          </Notice>
        </div>
      ) : null}

      <div
        role="tablist"
        aria-label="Report sections"
        className="flex gap-1 overflow-x-auto border-b border-line px-3 sm:px-5"
      >
        {tabs.map((item) => {
          const active = tab === item.key;
          return (
            <button
              key={item.key}
              type="button"
              role="tab"
              id={`report-tab-${item.key}`}
              aria-selected={active}
              aria-controls={`report-panel-${item.key}`}
              tabIndex={active ? 0 : -1}
              onClick={() => setTab(item.key)}
              className={cn(
                '-mb-px flex shrink-0 items-center gap-1.5 border-b-2 px-3 py-3 text-[0.8rem] font-semibold transition',
                active
                  ? 'border-brand-500 text-ink'
                  : 'border-transparent text-muted hover:text-ink',
              )}
            >
              {item.label}
              {item.count !== undefined ? (
                <span
                  className={cn(
                    'rounded px-1.5 py-0.5 text-[0.62rem] font-bold tabular-nums',
                    active
                      ? 'bg-brand-50 text-brand-700 dark:bg-brand-500/15 dark:text-brand-300'
                      : 'bg-surface-soft text-muted',
                  )}
                >
                  {item.count}
                </span>
              ) : null}
            </button>
          );
        })}
      </div>

      <div
        role="tabpanel"
        id={`report-panel-${tab}`}
        aria-labelledby={`report-tab-${tab}`}
        tabIndex={0}
      >
        {tab === 'overview' ? (
          <OverviewPanel run={run} counts={counts} modules={modules} duration={duration} profile={profile} />
        ) : null}

        {tab === 'findings' ? (
          <FindingsTable findings={findings} fullReport={fullReport} lockedFindings={lockedFindings} upgradeUrl={upgradeUrl} />
        ) : null}

        {tab === 'checks' ? <ChecksTable checks={checks} fullReport={fullReport} /> : null}

        {tab === 'actions' ? (
          <div className="px-5 py-5 sm:px-7">
            {fullReport && run.orchestration ? (
              <>
                <h2 className="text-[0.82rem] font-bold text-ink">Remediation</h2>
                {run.orchestration.summary?.decision ? (
                  <p className="mt-1.5 max-w-3xl text-[0.8rem] leading-6 text-muted">
                    {run.orchestration.summary.decision}
                  </p>
                ) : null}

                <div className="mt-4 grid grid-cols-3 gap-2">
                  <div className="rounded border border-line bg-surface p-3">
                    <p className="text-[0.58rem] font-bold tracking-[0.04em] text-muted">
                      Coverage
                    </p>
                    <p className="mt-0.5 font-display text-lg font-bold tracking-tight text-ink">
                      {run.orchestration.coverage?.percent ?? 0}%
                    </p>
                  </div>
                  <div className="rounded border border-line bg-surface p-3">
                    <p className="text-[0.58rem] font-bold tracking-[0.04em] text-muted">
                      Failed checks
                    </p>
                    <p className="mt-0.5 font-display text-lg font-bold tracking-tight text-ink">
                      {run.orchestration.summary?.failed ?? 0}
                    </p>
                  </div>
                  <div className="rounded border border-line bg-surface p-3">
                    <p className="text-[0.58rem] font-bold tracking-[0.04em] text-muted">
                      Ranked actions
                    </p>
                    <p className="mt-0.5 font-display text-lg font-bold tracking-tight text-ink">
                      {run.orchestration.summary?.ranked_actions ?? run.orchestration.next_actions?.length ?? 0}
                    </p>
                  </div>
                </div>

                <div className="mt-5">
                  <div className="flex items-center justify-between gap-3">
                    <h3 className="text-[0.78rem] font-bold text-ink">Actions</h3>
                    <span className="text-[0.66rem] font-semibold text-muted">Highest priority first</span>
                  </div>
                  {run.orchestration.next_actions?.length ? (
                    <ol className="mt-2 space-y-1.5">
                      {run.orchestration.next_actions.slice(0, 6).map((action, index) => (
                        <li
                          key={action.check_id}
                          className="flex items-start gap-2.5 rounded border border-line bg-canvas/40 px-3 py-2.5"
                        >
                          <span className="mt-0.5 font-mono text-[0.64rem] font-bold text-muted">
                            {String(index + 1).padStart(2, '0')}
                          </span>
                          <div className="min-w-0 flex-1">
                            <div className="flex flex-wrap items-center gap-1.5">
                              <SeverityBadge severity={action.severity} />
                              <span className="rounded bg-surface-soft px-1.5 py-0.5 text-[0.58rem] font-bold tracking-[0.04em] text-muted">
                                {action.priority} · {action.confidence}
                              </span>
                              <span className="text-[0.66rem] font-medium text-muted">{action.module_name}</span>
                            </div>
                            <p className="mt-1 text-[0.8rem] font-semibold text-ink">{action.title}</p>
                            <p className="mt-0.5 text-[0.74rem] leading-5 text-muted">
                              {action.remediation || action.summary}
                            </p>
                          </div>
                        </li>
                      ))}
                    </ol>
                  ) : (
                    <p className="mt-2 text-[0.78rem] leading-6 text-muted">
                      No actionable findings recorded.
                    </p>
                  )}
                </div>

                {run.orchestration.coverage?.missing_modules?.length ? (
                  <details className="group mt-4 rounded border border-line px-3 py-2.5">
                    <summary className="flex cursor-pointer list-none items-center justify-between gap-3 text-[0.76rem] font-semibold text-ink [&::-webkit-details-marker]:hidden">
                      <span>{run.orchestration.coverage.missing_modules.length} modules not requested</span>
                    </summary>
                    <div className="mt-2 flex flex-wrap gap-1.5">
                      {run.orchestration.coverage.missing_modules.map((module) => (
                        <span
                          key={module.id}
                          className="rounded border border-line bg-surface px-2 py-0.5 text-[0.66rem] font-medium text-muted"
                        >
                          {module.name}
                        </span>
                      ))}
                    </div>
                  </details>
                ) : null}

                <p className="mt-4 text-[0.66rem] leading-5 text-muted">
                  Evidence manifest{' '}
                  <code className="font-mono text-[0.64rem] text-muted-strong">
                    {run.orchestration.evidence?.manifest_digest?.slice(0, 16)}…
                  </code>
                  {' '}· Human review required
                </p>
              </>
            ) : (
              <AssessmentBriefPanel runId={run.id} enabled={fullReport} />
            )}
          </div>
        ) : null}

        {tab === 'compliance' && fullReport ? (
          <CompliancePanel runId={run.id} />
        ) : null}
      </div>

      <div className="flex flex-wrap items-center gap-2.5 border-t border-line bg-surface-soft/50 px-5 py-4 sm:px-7">
        {fullReport ? (
          <>
            <Button
              type="button"
              variant="secondary"
              size="sm"
              onClick={() => downloadJson(run, `vulncult-${run.id}.json`)}
            >
              JSON
            </Button>
            <ButtonAnchor href={api.runPdfUrl(run.id)} variant="secondary" size="sm">
              PDF
            </ButtonAnchor>
            {run.access?.report_export ? (
              <>
                <ButtonAnchor href={api.runExportUrl(run.id, 'sarif')} variant="secondary" size="sm">
                  SARIF
                </ButtonAnchor>
                <ButtonAnchor href={api.runExportUrl(run.id, 'csv')} variant="secondary" size="sm">
                  CSV
                </ButtonAnchor>
              </>
            ) : null}
          </>
        ) : (
          <ButtonLink to={upgradeUrl} variant="secondary" size="sm">
            Exports locked
          </ButtonLink>
        )}
        <Link
          to="/history"
          className="inline-flex h-9 items-center justify-center rounded px-3.5 text-[0.8rem] font-semibold text-muted-strong transition hover:bg-black/5 hover:text-ink focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand-400 focus-visible:ring-offset-2 focus-visible:ring-offset-canvas dark:hover:bg-white/5"
        >
          Back to history
        </Link>
        <span className="ml-auto hidden items-center gap-1.5 text-[0.7rem] font-semibold text-muted sm:flex">
          Bounded assessment
        </span>
      </div>
    </div>
  );
}

function DefinitionRow({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="grid grid-cols-[8.5rem_1fr] items-start gap-3 py-2.5">
      <dt className="text-[0.72rem] font-semibold text-muted">{label}</dt>
      <dd className="min-w-0 break-words text-[0.8rem] font-medium text-ink">{children}</dd>
    </div>
  );
}

function OverviewPanel({
  run,
  counts,
  modules,
  duration,
  profile,
}: {
  run: Run;
  counts: { total: number; findings: number; affected: number; passed: number; informational: number };
  modules: string[];
  duration: string | null;
  profile: string;
}) {
  const totals = run.summary.counts;
  const passRate = totals.total ? Math.round((totals.passed / totals.total) * 100) : 0;

  return (
    <div className="grid gap-x-10 gap-y-8 px-5 py-6 sm:px-7 lg:grid-cols-2">
      <section aria-labelledby="report-details">
        <h2
          id="report-details"
          className="mb-1 text-[0.66rem] font-bold tracking-[0.07em] text-muted uppercase"
        >
          Assessment details
        </h2>
        <dl className="divide-y divide-line border-t border-line">
          <DefinitionRow label="Target">{run.target}</DefinitionRow>
          <DefinitionRow label="Profile">{profile}</DefinitionRow>
          <DefinitionRow label="Started">{formatDate(run.created_at)}</DefinitionRow>
          <DefinitionRow label="Duration">{duration ?? 'Not recorded'}</DefinitionRow>
          <DefinitionRow label="Checks">
            {counts.total} total · {counts.passed} passed · {counts.informational} informational
          </DefinitionRow>
          <DefinitionRow label="Findings">
            {counts.findings} recorded · {counts.affected} affected
          </DefinitionRow>
          <DefinitionRow label="Authorization">
            {run.authorization?.attested
              ? `Attested${run.authorization.reference ? ` · ${run.authorization.reference}` : ''}`
              : 'Recorded at submission'}
          </DefinitionRow>
          <DefinitionRow label="Report ID">
            <span className="font-mono text-[0.72rem]">{run.id}</span>
          </DefinitionRow>
        </dl>
      </section>

      <section aria-labelledby="report-coverage">
        <h2
          id="report-coverage"
          className="mb-1 text-[0.66rem] font-bold tracking-[0.07em] text-muted uppercase"
        >
          Coverage
        </h2>
        <div className="border-t border-line pt-4">
          <div className="flex items-end justify-between gap-4">
            <div>
              <p className="font-display text-2xl font-bold leading-none tabular-nums text-ink">
                {passRate}%
              </p>
              <p className="mt-1 text-[0.72rem] text-muted">of checks passed</p>
            </div>
            <div className="text-right">
              <p className="font-display text-2xl font-bold leading-none tabular-nums text-ink">
                {modules.length}
              </p>
              <p className="mt-1 text-[0.72rem] text-muted">modules run</p>
            </div>
          </div>
          <div
            className="mt-3 flex h-1.5 overflow-hidden rounded bg-surface-soft"
            role="img"
            aria-label={`${passRate}% of checks passed`}
          >
            <span className="h-full bg-emerald-600" style={{ width: `${passRate}%` }} />
            <span className="h-full flex-1 bg-line-strong" />
          </div>
          <div className="mt-5">
            <p className="text-[0.72rem] font-semibold text-muted">Modules assessed</p>
            <ul className="mt-2 flex flex-wrap gap-1.5">
              {modules.length ? (
                modules.map((module) => (
                  <li
                    key={module}
                    className="rounded border border-line bg-surface-soft px-2 py-1 text-[0.7rem] font-semibold text-muted-strong"
                  >
                    {titleCase(module)}
                  </li>
                ))
              ) : (
                <li className="text-[0.75rem] text-muted">Not recorded</li>
              )}
            </ul>
          </div>
          <p className="mt-5 border-t border-line pt-3 text-[0.7rem] leading-5 text-muted">
            A clean result covers these modules only. It is not authenticated testing or a manual
            penetration test.
          </p>
        </div>
      </section>
    </div>
  );
}

function FindingsTable({
  findings,
  fullReport,
  lockedFindings,
  upgradeUrl,
}: {
  findings: Check[];
  fullReport: boolean;
  lockedFindings: number;
  upgradeUrl: string;
}) {
  if (!findings.length) {
    return (
      <div className="flex flex-col items-center justify-center gap-2 px-5 py-14 text-center">
        <span className="flex h-11 w-11 items-center justify-center rounded-full bg-emerald-50 text-emerald-600 dark:bg-emerald-500/10 dark:text-emerald-300">
          <CheckCircle size={22} aria-hidden="true" />
        </span>
        <p className="text-[0.86rem] font-bold text-ink">No actionable findings</p>
        <p className="max-w-sm text-[0.78rem] leading-6 text-muted">
          The selected modules did not identify issues above informational level.
        </p>
      </div>
    );
  }

  return (
    <div>
      <div className="hidden grid-cols-[6.5rem_minmax(0,1fr)_7rem_5.5rem_1.5rem] items-center gap-3 border-b border-line bg-surface-soft/60 px-5 py-2 text-[0.62rem] font-bold tracking-[0.05em] text-muted uppercase md:grid sm:px-7">
        <span>Severity</span>
        <span>Finding</span>
        <span>Module</span>
        <span>Status</span>
        <span />
      </div>
      <div className="divide-y divide-line">
        {findings.map((finding) => (
          <details key={finding.id} className="group">
            <summary className="grid cursor-pointer list-none items-center gap-2 px-5 py-3 transition hover:bg-surface-soft/60 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-brand-500/40 md:grid-cols-[6.5rem_minmax(0,1fr)_7rem_5.5rem_1.5rem] md:gap-3 sm:px-7 [&::-webkit-details-marker]:hidden">
              <span className="flex items-center gap-2 md:block">
                <SeverityBadge severity={finding.severity} />
              </span>
              <span className="min-w-0">
                <span className="block truncate text-[0.84rem] font-semibold text-ink">
                  {finding.title}
                </span>
                <span className="mt-0.5 flex flex-wrap items-center gap-x-2 gap-y-0.5 truncate font-mono text-[0.66rem] text-muted">
                  <span>{finding.id}</span>
                  {typeof finding.impact_score === 'number' ? (
                    <span className="font-sans font-semibold text-muted-strong">
                      {finding.impact_score.toFixed(1)}/10
                    </span>
                  ) : null}
                  {finding.confidence ? (
                    <span className="font-sans">{finding.confidence} confidence</span>
                  ) : null}
                </span>
              </span>
              <span className="hidden truncate text-[0.72rem] font-medium text-muted md:block">
                {finding.module_name}
              </span>
              <span className="hidden md:block">
                <StatusBadge status={finding.status} />
              </span>
              <CaretDown
                size={14}
                aria-hidden="true"
                className="hidden justify-self-end text-muted transition-transform duration-200 group-open:rotate-180 md:block"
              />
            </summary>
            <div className="border-t border-line bg-canvas/40 px-5 py-4 sm:px-7">
              <p className="max-w-3xl text-[0.82rem] leading-6 text-muted-strong">
                {finding.summary}
              </p>
              {finding.recommendation ? (
                <div className="mt-3 border-l-2 border-brand-300 pl-3">
                  <p className="text-[0.62rem] font-bold tracking-[0.05em] text-muted uppercase">
                    Remediation
                  </p>
                  <p className="mt-1 text-[0.8rem] leading-6 text-ink">{finding.recommendation}</p>
                </div>
              ) : null}
              {finding.evidence ? (
                <div className="mt-3">
                  <p className="text-[0.62rem] font-bold tracking-[0.05em] text-muted uppercase">
                    Evidence
                  </p>
                  <pre className="mt-1.5 max-h-64 overflow-auto rounded border border-line bg-surface p-3 font-mono text-[0.68rem] leading-5 text-muted-strong">
                    {JSON.stringify(finding.evidence, null, 2)}
                  </pre>
                </div>
              ) : finding.locked ? (
                <p className="mt-3 inline-flex items-center gap-1.5 rounded border border-line bg-surface px-3 py-2 text-[0.72rem] font-semibold text-muted">
                   Evidence locked
                </p>
              ) : null}
            </div>
          </details>
        ))}
      </div>
      {!fullReport ? (
        <div className="flex flex-col gap-3 border-t border-line bg-surface-soft/60 px-5 py-3.5 sm:flex-row sm:items-center sm:justify-between sm:px-7">
          <p className="text-[0.78rem] leading-6 text-muted">
            {lockedFindings > 0
              ? `${lockedFindings} ${lockedFindings === 1 ? 'finding is' : 'findings are'} hidden in the preview.`
              : 'Remediation detail is locked in the preview.'}
          </p>
          <ButtonLink to={upgradeUrl} variant="secondary" size="sm" className="shrink-0 self-start">
            See plans
          </ButtonLink>
        </div>
      ) : null}
    </div>
  );
}

const complianceStatusTone: Record<string, string> = {
  pass: 'border-emerald-200 bg-emerald-50 text-emerald-800 dark:border-emerald-500/30 dark:bg-emerald-500/10 dark:text-emerald-300',
  fail: 'border-red-200 bg-red-50 text-red-700 dark:border-red-500/30 dark:bg-red-500/10 dark:text-red-300',
  partial: 'border-amber-200 bg-amber-50 text-amber-800 dark:border-amber-500/30 dark:bg-amber-500/10 dark:text-amber-300',
  not_assessed: 'border-line bg-surface-soft text-muted',
};

function CompliancePanel({ runId }: { runId: string }) {
  const compliance = useQuery({
    queryKey: ['run-compliance', runId],
    queryFn: () => api.accountCompliance(runId),
    staleTime: 5 * 60_000,
    retry: false,
  });

  if (compliance.isLoading) {
    return (
      <div className="flex items-center justify-center px-5 py-14">
        <div className="breathing-dots text-brand-500" aria-hidden="true">
          <span className="dot" />
          <span className="dot" />
          <span className="dot" />
          <span className="dot" />
        </div>
        <span className="ml-3 text-[0.82rem] font-semibold text-muted">Mapping controls…</span>
      </div>
    );
  }

  if (compliance.isError || !compliance.data) {
    return (
      <p className="px-5 py-10 text-[0.82rem] leading-6 text-muted sm:px-7">
        Compliance mapping is available on paid plans. Upgrade to see how this assessment maps to
        PCI-DSS, SOC 2, ISO 27001 and HIPAA controls.
      </p>
    );
  }

  const { frameworks, disclaimer } = compliance.data;

  return (
    <div className="px-5 py-5 sm:px-7">
      <p className="max-w-3xl text-[0.78rem] leading-6 text-muted">{disclaimer}</p>
      <div className="mt-4 space-y-3">
        {frameworks.map((framework) => (
          <details key={framework.slug} className="group rounded border border-line">
            <summary className="flex cursor-pointer list-none items-center gap-3 px-4 py-3 transition hover:bg-surface-soft/60 [&::-webkit-details-marker]:hidden">
              <div className="min-w-0 flex-1">
                <p className="text-[0.84rem] font-semibold text-ink">
                  {framework.name}{' '}
                  <span className="font-normal text-muted">v{framework.version}</span>
                </p>
                <p className="mt-0.5 text-[0.72rem] text-muted">
                  {framework.summary.passing} passing · {framework.summary.failing} failing ·{' '}
                  {framework.summary.partial} partial · {framework.summary.not_assessed} not assessed
                </p>
              </div>
            </summary>
            <div className="divide-y divide-line border-t border-line">
              {framework.controls.map((control) => (
                <div key={control.id} className="flex items-start gap-3 px-4 py-2.5">
                  <span className="w-14 shrink-0 font-mono text-[0.72rem] font-semibold text-muted-strong">
                    {control.id}
                  </span>
                  <div className="min-w-0 flex-1">
                    <p className="text-[0.8rem] text-ink">{control.title}</p>
                    <p className="mt-0.5 font-mono text-[0.68rem] text-muted">
                      {control.checks.map((check) => check.id).join(', ') || 'no mapped checks'}
                    </p>
                  </div>
                  <span
                    className={cn(
                      'shrink-0 rounded border px-2 py-0.5 text-[0.62rem] font-bold uppercase tracking-[0.05em]',
                      complianceStatusTone[control.status],
                    )}
                  >
                    {control.status.replace('_', ' ')}
                  </span>
                </div>
              ))}
            </div>
          </details>
        ))}
      </div>
    </div>
  );
}

function ChecksTable({ checks, fullReport }: { checks: Check[]; fullReport: boolean }) {
  if (!checks.length) {
    return (
      <p className="px-5 py-8 text-[0.82rem] text-muted sm:px-7">
        No checks were recorded for this assessment.
      </p>
    );
  }

  return (
    <div>
      <div className="hidden grid-cols-[6.5rem_minmax(0,1fr)_8rem_6rem_1.5rem] items-center gap-3 border-b border-line bg-surface-soft/60 px-5 py-2 text-[0.62rem] font-bold tracking-[0.05em] text-muted uppercase md:grid sm:px-7">
        <span>Severity</span>
        <span>Check</span>
        <span>Module</span>
        <span>Status</span>
        <span />
      </div>
      <div className="divide-y divide-line">
        {checks.map((check) => (
          <details key={check.id} className="group">
            <summary className="grid cursor-pointer list-none items-center gap-2 px-5 py-2.5 transition hover:bg-surface-soft/60 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-brand-500/40 md:grid-cols-[6.5rem_minmax(0,1fr)_8rem_6rem_1.5rem] md:gap-3 sm:px-7 [&::-webkit-details-marker]:hidden">
              <span className="flex items-center gap-2 md:block">
                <SeverityBadge severity={check.severity} />
              </span>
              <span className="min-w-0">
                <span className="block truncate text-[0.82rem] font-medium text-ink">
                  {check.title}
                </span>
                <span className="mt-0.5 block truncate font-mono text-[0.64rem] text-muted">
                  {check.id}
                </span>
              </span>
              <span className="hidden truncate text-[0.72rem] text-muted md:block">
                {check.module_name}
              </span>
              <span className="hidden md:block">
                <StatusBadge status={check.status} />
              </span>
              <CaretDown
                size={14}
                aria-hidden="true"
                className="hidden justify-self-end text-muted transition-transform duration-200 group-open:rotate-180 md:block"
              />
            </summary>
            <div className="border-t border-line bg-canvas/40 px-5 py-3.5 sm:px-7">
              <p className="max-w-3xl text-[0.8rem] leading-6 text-muted-strong">{check.summary}</p>
              {check.recommendation ? (
                <p className="mt-2 max-w-3xl text-[0.78rem] leading-6 text-ink">
                  <span className="font-bold">Next: </span>
                  {check.recommendation}
                </p>
              ) : null}
              {check.evidence ? (
                <pre className="mt-2.5 max-h-64 overflow-auto rounded border border-line bg-surface p-3 font-mono text-[0.68rem] leading-5 text-muted-strong">
                  {JSON.stringify(check.evidence, null, 2)}
                </pre>
              ) : check.locked ? (
                <p className="mt-2.5 inline-flex items-center gap-1.5 rounded border border-line bg-surface px-3 py-2 text-[0.72rem] font-semibold text-muted">
                   Evidence locked
                </p>
              ) : null}
            </div>
          </details>
        ))}
      </div>
      {!fullReport ? (
        <p className="border-t border-line px-5 py-3 text-[0.72rem] text-muted sm:px-7">
          Evidence is hidden in preview reports.
        </p>
      ) : null}
    </div>
  );
}