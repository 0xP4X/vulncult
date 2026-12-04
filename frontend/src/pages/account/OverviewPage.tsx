import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Link } from 'react-router-dom';
import { api } from '../../lib/api';
import type { AccountResponse } from '../../lib/types';
import { cn, formatRelative, getPlanName, targetHostname } from '../../lib/utils';
import { useAccount } from './AccountLayout';
import { ButtonLink } from '../../components/ui/Button';
import { Badge, RiskBadge, SeverityBadge } from '../../components/ui/Badge';
import { Card, CardHeader, EmptyState, LockedNotice, PageHeader } from '../../components/account/Cards';
import { Notice } from '../../components/ui/Notice';
import { AttackSurfaceMap, ActivityTimeline, ModuleHealth } from '../../components/account/OverviewGraphics';
import { PostureDial, SeveritySplit, TrendChart } from './AccountCharts';

function greeting(name: string) {
  const hour = new Date().getHours();
  const part = hour < 12 ? 'Good morning' : hour < 18 ? 'Good afternoon' : 'Good evening';
  const first = name.trim().split(/\s+/)[0];
  return first ? `${part}, ${first}` : part;
}

/* ------------------------------------------------------------------ */
/* Free accounts with nothing scanned yet: a short, honest checklist.  */
/* ------------------------------------------------------------------ */

function GettingStarted({ account }: { account: AccountResponse }) {
  const price = account.checkout.price || 'GH₵29';
  const latest = account.reports[0];
  const steps = [
    {
      title: 'Confirm your email',
      body: 'Protects account recovery.',
      done: account.user.email_verified,
      action: null,
    },
    {
      title: 'Run your first check',
      body: 'Headers and cookies on a site you are authorized to test.',
      done: account.reports_total > 0,
      action: { to: '/account/new', label: 'Start a check' },
    },
    {
      title: 'Read the report',
      body: 'See what was observed and how to fix it.',
      done: false,
      action: latest ? { to: `/runs/${latest.id}`, label: 'Open report' } : null,
    },
    {
      title: 'Unlock full assessments',
      body: `All modules, full evidence, exports and API access for ${price}/mo.`,
      done: Boolean(account.entitlements.subscriber),
      action: { to: '/checkout/business', label: 'Upgrade' },
    },
  ];
  const done = steps.filter((step) => step.done).length;
  const r = 20;
  const circ = 2 * Math.PI * r;

  return (
    <div className="space-y-6">
      <PageHeader title={greeting(account.user.name)} description="A few steps to your first evidence-backed report." />
      <Card className="p-5 sm:p-6">
        <div className="flex items-center gap-4">
          <svg viewBox="0 0 48 48" className="size-12 -rotate-90" aria-hidden="true">
            <circle cx="24" cy="24" r={r} fill="none" stroke="var(--surface-soft)" strokeWidth="4" />
            <circle
              cx="24"
              cy="24"
              r={r}
              fill="none"
              stroke="var(--brand-500)"
              strokeWidth="4"
              strokeLinecap="round"
              strokeDasharray={`${(done / steps.length) * circ} ${circ}`}
            />
          </svg>
          <div>
            <p className="text-[0.95rem] font-semibold text-ink">Getting started</p>
            <p className="text-[0.78rem] text-muted">
              {done} of {steps.length} done
            </p>
          </div>
        </div>
        <ol className="mt-5 divide-y divide-line border-t border-line">
          {steps.map((step, index) => (
            <li key={step.title} className="flex items-center gap-4 py-3.5">
              <span
                className={cn(
                  'flex size-7 shrink-0 items-center justify-center rounded-full border text-[0.75rem] font-semibold',
                  step.done
                    ? 'border-[var(--status-pass)] bg-[color-mix(in_srgb,var(--status-pass)_14%,var(--surface))] text-[var(--status-pass)]'
                    : 'border-line-strong text-muted-strong',
                )}
                aria-hidden="true"
              >
                {step.done ? '✓' : index + 1}
              </span>
              <div className="min-w-0 flex-1">
                <p className={cn('text-[0.85rem] font-medium', step.done ? 'text-muted line-through decoration-line-strong' : 'text-ink')}>
                  {step.title}
                  {step.done ? <span className="sr-only"> (done)</span> : null}
                </p>
                <p className="mt-0.5 text-[0.76rem] text-muted">{step.body}</p>
              </div>
              {!step.done && step.action ? (
                <ButtonLink to={step.action.to} size="sm" variant={index === done ? 'primary' : 'secondary'} className="shrink-0">
                  {step.action.label}
                </ButtonLink>
              ) : null}
            </li>
          ))}
        </ol>
      </Card>
    </div>
  );
}

function OverviewSkeleton() {
  return (
    <div className="space-y-5" role="status" aria-busy="true" aria-label="Loading dashboard">
      <div className="skeleton h-12 w-72 rounded-sm" />
      <div className="grid gap-5 lg:grid-cols-[minmax(0,1.4fr)_minmax(0,1fr)]">
        <div className="skeleton h-56 rounded-md" />
        <div className="skeleton h-56 rounded-md" />
      </div>
      <div className="grid gap-5 lg:grid-cols-2">
        <div className="skeleton h-72 rounded-md" />
        <div className="skeleton h-72 rounded-md" />
      </div>
    </div>
  );
}

function Fact({ label, value, detail }: { label: string; value: string | number; detail?: string }) {
  return (
    <div>
      <p className="text-[0.72rem] font-medium text-muted">{label}</p>
      <p className="mt-1 text-[1.35rem] font-semibold leading-none tabular-nums text-ink">{value}</p>
      {detail ? <p className="mt-1 text-[0.72rem] text-muted">{detail}</p> : null}
    </div>
  );
}

export function AccountOverviewPage() {
  const { account } = useAccount();
  const [days, setDays] = useState(30);
  const subscriber = Boolean(account?.entitlements.subscriber || account?.entitlements.staff);
  const hasReports = (account?.reports_total ?? 0) > 0;

  const analyticsQuery = useQuery({
    queryKey: ['account-analytics', days],
    queryFn: () => api.accountAnalytics(days),
    enabled: subscriber || hasReports,
    staleTime: 60_000,
  });
  const analytics = analyticsQuery.data;

  if (!subscriber && !hasReports) return <GettingStarted account={account} />;
  if (analyticsQuery.isLoading) return <OverviewSkeleton />;
  if (!analytics) {
    return (
      <Notice
        tone="error"
        title="Workspace analytics did not load"
        action={
          <button
            type="button"
            onClick={() => void analyticsQuery.refetch()}
            className="text-[0.8rem] font-semibold text-brand-600 hover:underline dark:text-brand-400"
          >
            Try again
          </button>
        }
      >
        Your reports and findings are still available from the menu.
      </Notice>
    );
  }

  const summary = analytics.summary;
  const severityTotal = Object.values(analytics.severity_counts).reduce((sum, count) => sum + count, 0);
  const scanDelta = summary.scans_in_period - analytics.comparison.scans_previous;
  const planName = getPlanName(account);
  const reports = account.reports;

  const status = summary.latest_scan_at
    ? `${summary.targets_total} ${summary.targets_total === 1 ? 'target' : 'targets'} on ${planName}. Last scan ${formatRelative(summary.latest_scan_at)}.`
    : `${planName}. Run your first assessment to see your posture.`;

  return (
    <div className="space-y-5">
      <PageHeader
        title={greeting(account.user.name)}
        description={status}
        actions={
          <>
            <div className="inline-flex rounded-sm border border-line bg-surface p-0.5" role="group" aria-label="Analytics period">
              {[30, 90].map((value) => (
                <button
                  key={value}
                  type="button"
                  aria-pressed={days === value}
                  onClick={() => setDays(value)}
                  className={cn(
                    'h-8 rounded-sm px-3 text-[0.78rem] font-medium transition',
                    days === value ? 'bg-brand-500 text-white' : 'text-muted hover:text-ink',
                  )}
                >
                  {value} days
                </button>
              ))}
            </div>
            <ButtonLink to="/account/new" size="sm">
              New assessment
            </ButtonLink>
          </>
        }
      />

      {!subscriber ? (
        <LockedNotice
          title="Free preview"
          body={`One finding visible per report. Business unlocks full reports for ${account.checkout.price || 'GH₵29'}/mo.`}
        />
      ) : null}

      {/* Posture + severity */}
      <div className="grid gap-5 lg:grid-cols-[minmax(0,1.35fr)_minmax(0,1fr)]">
        <Card className="p-5 sm:p-6">
          <div className="grid items-center gap-6 sm:grid-cols-[auto_minmax(0,1fr)]">
            <PostureDial score={analytics.posture.score} grade={analytics.posture.grade} label={analytics.posture.label} />
            <div>
              <p className="text-[0.75rem] font-medium text-muted">Security posture</p>
              <p className="mt-0.5 text-[1.15rem] font-semibold text-ink">{analytics.posture.label || 'Not scored yet'}</p>
              <p className="mt-1 text-[0.76rem] leading-5 text-muted">
                From open findings on the latest scan of each target.
              </p>
              <div className="mt-5 grid grid-cols-3 gap-4 border-t border-line pt-4">
                <Fact label="Open findings" value={severityTotal} />
                <Fact label="Coverage" value={summary.coverage_percent === null ? '—' : `${summary.coverage_percent}%`} />
                <Fact
                  label={`Scans, ${days}d`}
                  value={summary.scans_in_period}
                  detail={scanDelta ? `${scanDelta > 0 ? '+' : ''}${scanDelta} vs previous` : 'Same as previous'}
                />
              </div>
            </div>
          </div>
        </Card>

        <Card className="flex flex-col p-5 sm:p-6">
          <p className="text-[0.85rem] font-semibold text-ink">Open findings by severity</p>
          <p className="mt-0.5 text-[0.76rem] text-muted">
            {severityTotal ? `${severityTotal} across ${summary.targets_total} ${summary.targets_total === 1 ? 'target' : 'targets'}` : 'Nothing open right now'}
          </p>
          <div className="mt-5">
            <SeveritySplit counts={analytics.severity_counts} />
          </div>
          <div className="mt-auto flex flex-wrap items-center justify-between gap-3 border-t border-line pt-4 text-[0.76rem] text-muted">
            <span>
              API: <span className="font-medium text-ink">{summary.api_requests.toLocaleString()}</span> of{' '}
              {account.limits.monthly_requests.toLocaleString()} requests
            </span>
            <Link to="/account/findings" className="font-semibold text-brand-600 hover:underline dark:text-brand-400">
              Review findings
            </Link>
          </div>
        </Card>
      </div>

      <VulnerabilityAlerts />

      {/* Attack surface + priority fixes */}
      <div className="grid gap-5 lg:grid-cols-2">
        <Card>
          <CardHeader title="Attack surface" href="/account/assets" linkLabel="All assets" />
          <div className="p-5">
            {analytics.targets.length ? (
              <AttackSurfaceMap targets={analytics.targets} />
            ) : (
              <EmptyState art="asset" title="No targets yet" body="Targets you assess appear here, coloured by their highest open risk.">
                <ButtonLink to="/account/new" size="sm">
                  Assess a target
                </ButtonLink>
              </EmptyState>
            )}
          </div>
        </Card>

        <Card>
          <CardHeader title="Priority fixes" href="/account/findings" linkLabel="All findings" />
          {analytics.findings.length ? (
            <ol className="divide-y divide-line">
              {analytics.findings.slice(0, 6).map((finding) => (
                <li key={finding.check_id}>
                  <Link
                    to={`/runs/${finding.run_id}`}
                    className="group flex items-start gap-3 px-5 py-3.5 transition hover:bg-surface-soft/50"
                  >
                    <SeverityBadge severity={finding.severity} className="mt-0.5 shrink-0 px-2 py-0.5 text-[0.7rem]" />
                    <div className="min-w-0 flex-1">
                      <p className="truncate text-[0.85rem] font-medium text-ink group-hover:text-brand-600 dark:group-hover:text-brand-300">
                        {finding.title}
                      </p>
                      <p className="mt-0.5 truncate text-[0.76rem] text-muted">
                        {finding.module_name}, {finding.asset_count} {finding.asset_count === 1 ? 'asset' : 'assets'}
                      </p>
                    </div>
                  </Link>
                </li>
              ))}
            </ol>
          ) : (
            <EmptyState
              tone="success"
              title={summary.reports_total ? 'Nothing to fix right now' : 'No findings yet'}
              body={
                summary.reports_total
                  ? 'The latest scan of each target has no open warnings or failures.'
                  : 'Run an assessment to see prioritised fixes here.'
              }
            />
          )}
        </Card>
      </div>

      {/* Activity chart */}
      <Card className="p-5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2 className="text-[0.85rem] font-semibold text-ink">Scan activity</h2>
          <span className="text-[0.76rem] text-muted">Last {days} days</span>
        </div>
        <div className="mt-4">
          <TrendChart data={analytics.trend} />
        </div>
      </Card>

      {/* Module health + recent */}
      <div className="grid gap-5 lg:grid-cols-[minmax(0,1.2fr)_minmax(0,1fr)]">
        <Card>
          <CardHeader title="Weakest modules" description="Lowest pass rate across your latest scans" href="/modules" linkLabel="Module catalog" />
          <div className="p-5">
            {analytics.modules.length ? (
              <ModuleHealth modules={analytics.modules} />
            ) : (
              <p className="text-[0.8rem] text-muted">Module results appear after your first full assessment.</p>
            )}
          </div>
        </Card>

        <Card>
          <CardHeader title={analytics.activity.length ? 'Recent activity' : 'Recent reports'} href="/account/reports" linkLabel="All reports" />
          <div className="p-5">
            {analytics.activity.length ? (
              <ActivityTimeline items={analytics.activity.slice(0, 6)} />
            ) : reports.length ? (
              <ul className="divide-y divide-line">
                {reports.slice(0, 5).map((report) => (
                  <li key={report.id}>
                    <Link to={`/runs/${report.id}`} className="flex items-center justify-between gap-3 py-2.5 hover:text-brand-600">
                      <span className="min-w-0">
                        <span className="block truncate text-[0.82rem] font-medium text-ink">{targetHostname(report.target)}</span>
                        <span className="text-[0.74rem] text-muted">{formatRelative(report.created_at)}</span>
                      </span>
                      {report.risk ? <RiskBadge risk={report.risk} className="shrink-0 px-2 py-1 text-[0.7rem]" /> : null}
                    </Link>
                  </li>
                ))}
              </ul>
            ) : (
              <EmptyState art="report" title="No reports yet" body="Reports from your assessments appear here." />
            )}
          </div>
        </Card>
      </div>
    </div>
  );
}

/** New KEV or high-EPSS CVEs matching software detected on the user's sites. Hidden when there are none. */
function VulnerabilityAlerts() {
  const queryClient = useQueryClient();
  const alertsQuery = useQuery({ queryKey: ['alerts'], queryFn: api.alerts, retry: false });
  const markRead = useMutation({
    mutationFn: (id: number) => api.markAlertRead(id),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ['alerts'] }),
  });
  const alerts = alertsQuery.data?.alerts ?? [];
  if (!alerts.length) return null;
  const unread = alertsQuery.data?.unread ?? 0;
  return (
    <Card>
      <CardHeader
        title="Vulnerability alerts"
        description={`${unread} unread · newly exploited or likely-to-be-exploited CVEs matching software on your sites (version-based, not proven)`}
      />
      <ul className="divide-y divide-line">
        {alerts.slice(0, 8).map((alert) => (
          <li key={alert.id} className={cn('flex flex-col gap-2 px-5 py-3.5 sm:flex-row sm:items-center', alert.read_at && 'opacity-70')}>
            <div className="min-w-0 flex-1">
              <p className="flex flex-wrap items-center gap-2 text-[0.84rem] font-medium text-ink">
                {!alert.read_at ? <span className="size-2 shrink-0 rounded-full bg-brand-500" aria-label="Unread" /> : null}
                <Link to={`/intelligence/${encodeURIComponent(alert.cve_id)}`} className="font-mono hover:text-brand-600">
                  {alert.cve_id}
                </Link>
                {alert.reason === 'kev' ? (
                  <Badge variant="critical" size="sm">KEV</Badge>
                ) : (
                  <Badge variant="high" size="sm">EPSS {alert.epss !== null ? `${Math.round(alert.epss * 100)}%` : ''}</Badge>
                )}
              </p>
              <p className="mt-0.5 break-words text-[0.76rem] text-muted">
                <Link to={`/runs/${alert.run_id}`} className="font-mono hover:text-brand-600">{alert.hostname}</Link>
                {' · '}
                {alert.product} {alert.detected_version}
                {alert.fixed_version ? `, fixed in ${alert.fixed_version}` : ''} · {formatRelative(alert.created_at)}
              </p>
            </div>
            {!alert.read_at ? (
              <button
                type="button"
                onClick={() => markRead.mutate(alert.id)}
                disabled={markRead.isPending}
                className="self-start text-[0.76rem] font-semibold text-brand-600 hover:text-brand-700 disabled:opacity-50 sm:self-center dark:text-brand-400"
              >
                Mark read
              </button>
            ) : null}
          </li>
        ))}
      </ul>
    </Card>
  );
}
