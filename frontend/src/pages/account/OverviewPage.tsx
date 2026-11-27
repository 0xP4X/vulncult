import { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Link } from 'react-router-dom';
import { api } from '../../lib/api';
import type { AccountResponse } from '../../lib/types';
import { cn, formatRelative, getPlanName, targetHostname } from '../../lib/utils';
import { useAccount } from './AccountLayout';
import { ButtonLink } from '../../components/ui/Button';
import { RiskBadge, SeverityBadge } from '../../components/ui/Badge';
import { Container } from '../../components/ui/Container';
import { SecurityRadar } from '../../components/ui/SecurityRadar';
import {
  Card,
  CardHeader,
  EmptyState,
  LockedNotice,
  Notice,
  PageHeader,
  StatCard,
} from '../../components/account/Cards';
import { DashboardIcon } from '../../components/account/DashboardIcon';
import {
  ActivityHeatmap,
  ModuleCoverage,
  PostureRing,
  SeverityDonut,
  TrendChart,
} from './AccountCharts';
import { AccountLoading } from './AccountLoading';

function FreeOnboarding({ account }: { account: AccountResponse }) {
  const price = account.checkout.price || 'GH₵29';
  return (
    <div className="space-y-6">
      <PageHeader
        eyebrow="Workspace"
        title="Your security command center"
        description="Run an assessment against a target you are authorized to test."
        actions={
          <ButtonLink to="/account/new" size="sm">
            New assessment
          </ButtonLink>
        }
      />

      <section className="dark relative overflow-hidden rounded-2xl border border-line bg-navy-900 shadow-[var(--shadow-card)]">
        <div className="hero-mesh absolute inset-0" aria-hidden="true" />
        <div className="hero-grid-lines absolute inset-0 opacity-70" aria-hidden="true" />
        <div className="relative grid items-center gap-8 p-6 sm:p-8 lg:grid-cols-[1.15fr_0.85fr]">
          <div>
            <span className="status-pill">
              <span className="glow-dot" />
              Free preview
            </span>
            <h2 className="mt-4 max-w-xl text-balance text-[1.65rem] font-semibold leading-tight text-white sm:text-[1.9rem]">
              See your external attack surface in minutes.
            </h2>
            <p className="mt-3 max-w-xl text-[0.86rem] leading-6 text-white/60">
              One scan per day and one visible finding. Upgrade to Business for full evidence,
              exports, scheduled scans and API access from {price}/mo.
            </p>
            <div className="mt-6 flex flex-wrap gap-3">
              <ButtonLink to="/account/new" size="sm">
                Run first assessment
              </ButtonLink>
              <ButtonLink
                to="/pricing"
                size="sm"
                variant="secondary"
                className="border-white/15 bg-white/5 text-white hover:border-white/25 hover:bg-white/10"
              >
                Compare plans
              </ButtonLink>
            </div>
            <dl className="mt-7 grid max-w-md grid-cols-3 gap-3 border-t border-white/10 pt-5">
              {[
                ['01', 'Scope'],
                ['02', 'Checks'],
                ['03', 'Evidence'],
              ].map(([step, label]) => (
                <div key={step}>
                  <dt className="font-mono text-[0.68rem] text-white/40">{step}</dt>
                  <dd className="mt-1 text-[0.78rem] font-medium text-white/80">{label}</dd>
                </div>
              ))}
            </dl>
          </div>
          <SecurityRadar className="mx-auto w-full max-w-[300px] text-white/50" />
        </div>
      </section>

      <div className="grid gap-4 md:grid-cols-3">
        <OnboardingCard
          step="01"
          icon="Target"
          title="Run an assessment"
          body="Test a target you own or are authorized to assess."
          to="/account/new"
          cta="New assessment"
        />
        <OnboardingCard
          step="02"
          icon="Gauge"
          title="Browse modules"
          body="See which checks run for each profile."
          to="/modules"
          cta="View modules"
          variant="secondary"
        />
        <OnboardingCard
          step="03"
          icon="ShieldCheck"
          title="Unlock full evidence"
          body="Full findings, remediation, exports and API access."
          to="/pricing"
          cta="Pricing"
          variant="secondary"
        />
      </div>
    </div>
  );
}

function OnboardingCard({
  step,
  icon,
  title,
  body,
  to,
  cta,
  variant = 'primary',
}: {
  step: string;
  icon: 'Target' | 'Gauge' | 'ShieldCheck';
  title: string;
  body: string;
  to: string;
  cta: string;
  variant?: 'primary' | 'secondary';
}) {
  return (
    <Card className="surface-card-hover flex flex-col p-5">
      <div className="flex items-start justify-between gap-3">
        <span className="flex h-10 w-10 items-center justify-center rounded-xl border border-line bg-surface-soft text-brand-600 dark:text-brand-300">
          <DashboardIcon name={icon} className="h-4.5 w-4.5" />
        </span>
        <span className="font-mono text-[0.68rem] text-muted">{step}</span>
      </div>
      <h3 className="mt-4 text-[0.95rem] font-semibold text-ink">{title}</h3>
      <p className="mt-1.5 text-[0.8rem] leading-5 text-muted">{body}</p>
      <div className="mt-auto pt-5">
        <ButtonLink
          to={to}
          size="sm"
          className="w-full"
          variant={variant === 'primary' ? undefined : 'secondary'}
        >
          {cta}
        </ButtonLink>
      </div>
    </Card>
  );
}

function OverviewSkeleton() {
  return (
    <div className="space-y-4" role="status" aria-label="Loading dashboard">
      <div className="h-52 animate-pulse rounded-2xl border border-line bg-surface" />
      <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
        {[0, 1, 2, 3].map((item) => (
          <div key={item} className="h-32 animate-pulse rounded-xl border border-line bg-surface" />
        ))}
      </div>
      <div className="grid gap-4 xl:grid-cols-[minmax(0,1.6fr)_minmax(300px,1fr)]">
        <div className="h-80 animate-pulse rounded-xl border border-line bg-surface" />
        <div className="h-80 animate-pulse rounded-xl border border-line bg-surface" />
      </div>
    </div>
  );
}

function AnalyticsError({ retry }: { retry: () => void }) {
  return (
    <Notice tone="danger" title="Could not load workspace analytics">
      <p>Your account and saved reports are still available.</p>
      <button
        type="button"
        onClick={retry}
        className="mt-2 text-[0.78rem] font-semibold text-red-800 underline underline-offset-2 dark:text-red-200"
      >
        Retry
      </button>
    </Notice>
  );
}

function MiniStat({ label, value, tone }: { label: string; value: string; tone?: 'good' | 'warn' | 'danger' }) {
  return (
    <div className="rounded-xl border border-white/10 bg-white/[0.04] px-3.5 py-3">
      <dt className="text-[0.62rem] font-semibold uppercase tracking-[0.14em] text-white/40">{label}</dt>
      <dd
        className={cn(
          'metric-value mt-1.5 text-[1.05rem] font-semibold leading-none',
          tone === 'danger' ? 'text-rose-300' : tone === 'warn' ? 'text-amber-300' : 'text-white',
        )}
      >
        {value}
      </dd>
    </div>
  );
}

const severityRank: Record<string, number> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
  info: 4,
};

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

  if (!account || !account.user) {
    return (
      <section className="py-6 sm:py-8">
        <Container>
          <AccountLoading label="Loading dashboard" />
        </Container>
      </section>
    );
  }

  if (!subscriber && !hasReports) return <FreeOnboarding account={account} />;
  if (analyticsQuery.isLoading) return <OverviewSkeleton />;
  if (!analytics) {
    return <AnalyticsError retry={() => void analyticsQuery.refetch()} />;
  }

  const summary = analytics.summary;
  const priorityFindings = analytics.findings.slice(0, 5);
  const severityTotal = Object.values(analytics.severity_counts).reduce((sum, count) => sum + count, 0);
  const coverage = summary.coverage_percent;
  const reports = account.reports;
  const planName = getPlanName(account);
  const scanDelta = summary.scans_in_period - analytics.comparison.scans_previous;
  const postureScore = analytics.posture.score;
  const firstName = account.user.name?.trim().split(/\s+/)[0] || 'there';
  const latestScan = summary.latest_scan_at ? formatRelative(summary.latest_scan_at) : 'No scans yet';
  const scanSpark = analytics.trend.slice(-14).map((point) => point.scans);
  const findingSpark = analytics.trend.slice(-14).map((point) => point.findings);
  const topTargets = [...analytics.targets]
    .sort((a, b) => (severityRank[a.risk] ?? 9) - (severityRank[b.risk] ?? 9) || b.findings - a.findings)
    .slice(0, 5);
  const activity = analytics.activity.slice(0, 6);
  const postureHeadline =
    postureScore === null
      ? 'Your first assessment is the baseline.'
      : postureScore >= 90
        ? 'Your external surface is holding strong.'
        : postureScore >= 75
          ? 'A solid baseline with room to tighten.'
          : postureScore >= 50
            ? 'A few exposures need attention.'
            : 'Prioritize the critical findings now.';

  return (
    <div className="space-y-5">
      <PageHeader
        eyebrow={`${planName} workspace`}
        title={`Good to see you, ${firstName}.`}
        description={
          summary.targets_total
            ? `${summary.targets_total} target${summary.targets_total === 1 ? '' : 's'} monitored · ${latestScan} · ${summary.reports_total.toLocaleString()} reports`
            : 'Run your first assessment to establish a baseline.'
        }
        actions={
          <>
            <div className="inline-flex rounded-lg border border-line bg-surface p-0.5" aria-label="Analytics period">
              {[30, 90].map((value) => (
                <button
                  key={value}
                  type="button"
                  onClick={() => setDays(value)}
                  className={cn(
                    'h-8 rounded-md px-3 text-[0.78rem] font-semibold transition',
                    days === value
                      ? 'bg-brand-500 text-white shadow-sm'
                      : 'text-muted hover:text-ink dark:hover:text-ink',
                  )}
                >
                  {value}d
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
          body={`One finding visible. Business unlocks full reports for ${account.checkout.price || 'GH₵29'}/mo.`}
        >
          <ButtonLink to="/checkout/business" size="sm">
            Upgrade
          </ButtonLink>
        </LockedNotice>
      ) : null}

      <section className="dark relative overflow-hidden rounded-2xl border border-line bg-navy-900 shadow-[var(--shadow-card)]">
        <div className="hero-mesh absolute inset-0" aria-hidden="true" />
        <div className="hero-grid-lines absolute inset-0 opacity-60" aria-hidden="true" />
        <div className="relative grid items-center gap-6 p-5 sm:p-6 lg:grid-cols-[auto_minmax(0,1fr)] lg:gap-8">
          <PostureRing score={postureScore} grade={analytics.posture.grade} label={analytics.posture.label} />
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2.5">
              <span className="status-pill">
                <span className="glow-dot" />
                Workspace live
              </span>
              <span className="text-[0.7rem] text-white/45">Last scan {latestScan}</span>
            </div>
            <h2 className="mt-3 max-w-2xl text-balance text-[1.35rem] font-semibold leading-tight text-white sm:text-[1.55rem]">
              {postureHeadline}
            </h2>
            <p className="mt-1.5 max-w-2xl text-[0.82rem] leading-6 text-white/55">
              Posture is calculated from active findings on the latest scan of each target. Coverage
              and severity move together — fix the highest-risk items first.
            </p>
            <dl className="mt-5 grid grid-cols-2 gap-2 sm:grid-cols-4">
              <MiniStat label="Targets" value={summary.targets_total.toLocaleString()} />
              <MiniStat label={`Scans ${days}d`} value={summary.scans_in_period.toLocaleString()} />
              <MiniStat
                label="Findings"
                value={severityTotal.toLocaleString()}
                tone={severityTotal ? 'danger' : undefined}
              />
              <MiniStat
                label="Coverage"
                value={coverage === null ? '—' : `${coverage}%`}
                tone={coverage === null ? undefined : coverage >= 80 ? 'good' : 'warn'}
              />
            </dl>
          </div>
        </div>
      </section>

      <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
        <StatCard
          label="Security posture"
          value={postureScore === null ? '—' : postureScore}
          detail={analytics.posture.grade ? `${analytics.posture.label} · grade ${analytics.posture.grade}` : analytics.posture.label}
          icon="ShieldCheck"
          accent
          spark={findingSpark}
          sparkTone="success"
        />
        <StatCard
          label="Active findings"
          value={severityTotal}
          detail={
            summary.targets_total
              ? `${summary.targets_total} target${summary.targets_total === 1 ? '' : 's'} in scope`
              : 'No targets yet'
          }
          icon="Bug"
          spark={findingSpark}
          sparkTone="danger"
        />
        <StatCard
          label="Coverage"
          value={coverage === null ? '—' : `${coverage}%`}
          detail={coverage === null ? 'No module coverage yet' : `${summary.checks_total.toLocaleString()} checks recorded`}
          icon="Gauge"
          spark={scanSpark}
          sparkTone="success"
        />
        <StatCard
          label="API usage"
          value={summary.api_requests.toLocaleString()}
          detail={`${summary.active_keys} key${summary.active_keys === 1 ? '' : 's'} · limit ${account.limits.monthly_requests.toLocaleString()}`}
          icon="Plugs"
          meter={{ value: summary.api_requests, max: account.limits.monthly_requests }}
        />
      </div>

      <div className="grid gap-4 xl:grid-cols-[minmax(0,1.6fr)_minmax(300px,1fr)]">
        <Card>
          <CardHeader
            title="Exposure trend"
            description={`Findings and scan activity over the last ${days} days`}
            icon="Gauge"
            action={
              <span className="text-[0.72rem] text-muted">
                {summary.findings_in_period.toLocaleString()} findings · {summary.scans_in_period.toLocaleString()} scans
                {scanDelta !== 0 ? ` · ${scanDelta > 0 ? '+' : ''}${scanDelta} vs prior` : ''}
              </span>
            }
          />
          <div className="px-4 pb-2 pt-4 sm:px-5">
            <TrendChart data={analytics.trend} />
          </div>
          <div className="border-t border-line">
            <ActivityHeatmap data={analytics.trend} />
          </div>
        </Card>

        <Card>
          <CardHeader title="Risk distribution" description="Active findings by severity" icon="WarningCircle" />
          <div className="px-5 py-5">
            <SeverityDonut counts={analytics.severity_counts} />
          </div>
          <div className="border-t border-line px-5 py-4">
            <div className="flex items-center justify-between text-[0.74rem]">
              <span className="text-muted">Highest risk target</span>
              {topTargets[0] ? (
                <Link
                  to={`/runs/${topTargets[0].run_id}`}
                  className="inline-flex items-center gap-1.5 font-semibold text-brand-600 hover:text-brand-700 dark:text-brand-300"
                >
                  {topTargets[0].host}
                  <DashboardIcon name="CaretRight" className="h-3 w-3" />
                </Link>
              ) : (
                <span className="text-muted">—</span>
              )}
            </div>
          </div>
        </Card>
      </div>

      <div className="grid gap-4 xl:grid-cols-2">
        <Card>
          <CardHeader
            title="Priority fixes"
            description="Ordered by severity and blast radius"
            icon="Bug"
            href="/account/findings"
            linkLabel="All findings"
          />
          {priorityFindings.length ? (
            <div className="divide-y divide-line">
              {priorityFindings.map((finding) => (
                <Link
                  key={finding.check_id}
                  to={`/runs/${finding.run_id}`}
                  className="group flex items-start gap-3 px-5 py-3.5 transition hover:bg-surface-soft/60"
                >
                  <span
                    className={cn(
                      'mt-1 h-2 w-2 shrink-0 rounded-full',
                      finding.severity === 'critical'
                        ? 'bg-severity-critical'
                        : finding.severity === 'high'
                          ? 'bg-severity-high'
                          : finding.severity === 'medium'
                            ? 'bg-severity-medium'
                            : 'bg-severity-low',
                    )}
                  />
                  <div className="min-w-0 flex-1">
                    <p className="truncate text-[0.84rem] font-medium text-ink group-hover:text-brand-600 dark:group-hover:text-brand-300">
                      {finding.title}
                    </p>
                    <p className="mt-0.5 truncate text-[0.74rem] text-muted">
                      {finding.module_name} · {finding.asset_count} asset{finding.asset_count === 1 ? '' : 's'}
                    </p>
                  </div>
                  <SeverityBadge severity={finding.severity} className="mt-0.5 shrink-0 px-2 py-0.5 text-[0.66rem]" />
                  <DashboardIcon
                    name="CaretRight"
                    className="mt-1 hidden h-3.5 w-3.5 text-muted transition group-hover:translate-x-0.5 group-hover:text-brand-600 sm:block"
                  />
                </Link>
              ))}
            </div>
          ) : (
            <EmptyState
              tone="success"
              title={summary.reports_total ? 'No active findings' : 'No findings yet'}
              body={
                summary.reports_total
                  ? 'The latest scans have no active warnings or failures.'
                  : 'Run an assessment to see prioritized fixes here.'
              }
            />
          )}
        </Card>

        <Card>
          <CardHeader
            title="Targets"
            description="Latest posture for each host"
            icon="Globe"
            href="/account/assets"
            linkLabel="All assets"
          />
          {topTargets.length ? (
            <div className="divide-y divide-line">
              {topTargets.map((target) => (
                <Link
                  key={target.host}
                  to={`/runs/${target.run_id}`}
                  className="group flex items-center gap-3 px-5 py-3.5 transition hover:bg-surface-soft/60"
                >
                  <span className="flex h-9 w-9 shrink-0 items-center justify-center rounded-xl border border-line bg-surface-soft font-mono text-[0.78rem] font-semibold uppercase text-brand-700 dark:text-brand-300">
                    {target.host.charAt(0) || 'V'}
                  </span>
                  <div className="min-w-0 flex-1">
                    <p className="truncate text-[0.84rem] font-medium text-ink group-hover:text-brand-600 dark:group-hover:text-brand-300">
                      {target.host}
                    </p>
                    <p className="mt-0.5 truncate text-[0.72rem] text-muted">
                      {target.profile} · {target.findings} findings · {formatRelative(target.last_scan)}
                    </p>
                  </div>
                  <div className="hidden w-20 shrink-0 sm:block">
                    <div className="h-1.5 overflow-hidden rounded-full bg-surface-soft">
                      <div
                        className="h-full rounded-full bg-gradient-to-r from-brand-400 to-brand-600"
                        style={{ width: `${target.coverage ?? 0}%` }}
                      />
                    </div>
                    <p className="mt-1 text-right text-[0.62rem] text-muted">
                      {target.coverage === null ? '—' : `${target.coverage}%`}
                    </p>
                  </div>
                  <RiskBadge risk={target.risk} className="shrink-0 px-2 py-1 text-[0.66rem]" />
                </Link>
              ))}
            </div>
          ) : (
            <EmptyState title="No targets yet" body="Run an assessment and the latest posture will appear here." />
          )}
        </Card>
      </div>

      <div className="grid gap-4 xl:grid-cols-[minmax(0,1.2fr)_minmax(0,0.8fr)]">
        <Card>
          <CardHeader
            title="Coverage by module"
            description="Pass rate across the latest checks"
            icon="Files"
            href="/modules"
            linkLabel="Module catalog"
          />
          <ModuleCoverage modules={analytics.modules} />
        </Card>

        <Card>
          <CardHeader title="Recent activity" description="Scans, keys and billing events" icon="Scroll" />
          {activity.length ? (
            <div className="px-5 py-4">
              <ol className="relative space-y-4 border-l border-line pl-4">
                {activity.map((item) => (
                  <li key={item.id} className="relative">
                    <span className="absolute -left-[21px] top-1 flex h-2.5 w-2.5 items-center justify-center rounded-full border border-surface bg-brand-500" />
                    <Link to={item.href} className="group block">
                      <p className="truncate text-[0.8rem] font-medium text-ink group-hover:text-brand-600 dark:group-hover:text-brand-300">
                        {item.title}
                      </p>
                      <p className="mt-0.5 text-[0.72rem] text-muted">
                        {item.detail} · {formatRelative(item.at)}
                      </p>
                    </Link>
                  </li>
                ))}
              </ol>
            </div>
          ) : (
            <EmptyState title="No activity yet" body="Scan activity will appear here as your workspace runs." />
          )}
          <div className="border-t border-line px-5 py-3">
            <Link
              to="/account/reports"
              className="inline-flex items-center gap-1.5 text-[0.76rem] font-semibold text-brand-600 hover:text-brand-700 dark:text-brand-300"
            >
              View all reports
              <DashboardIcon name="CaretRight" className="h-3 w-3" />
            </Link>
          </div>
        </Card>
      </div>

      {reports.length > 0 ? (
        <p className="text-center text-[0.7rem] text-muted">
          Showing {reports.length} of {account.reports_total.toLocaleString()} saved reports. Data refreshes automatically.
        </p>
      ) : null}
    </div>
  );
}
