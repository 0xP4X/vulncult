import { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Link } from 'react-router-dom';
import {
  ArrowUpRight,
  ChartLineUp,
  Clock,
  CreditCard,
  Crosshair,
  FileMagnifyingGlass,
  Gauge,
  Globe,
  Key,
  Lock,
  Plus,
  ShieldCheck,
  WarningCircle,
} from '@phosphor-icons/react';
import type { Icon } from '@phosphor-icons/react';
import { api } from '../../lib/api';
import type { AccountAnalytics, AccountResponse } from '../../lib/types';
import { cn, formatDay, formatRelative, getPlanName, hasBillingPlan, targetHostname } from '../../lib/utils';
import { useAccount } from './AccountLayout';
import { ButtonLink } from '../../components/ui/Button';
import { RiskBadge, SeverityBadge } from '../../components/ui/Badge';
import {
  Card,
  CardHeader,
  EmptyState,
  LockedNotice,
  Notice,
  PageHeader,
  StatCard,
} from '../../components/account/Cards';
import { SeveritySplit, TrendChart } from './AccountCharts';

function ActivityGlyph({ type }: { type: string }) {
  const IconComponent = type === 'billing' ? CreditCard : type === 'api_key' ? Key : FileMagnifyingGlass;
  return (
    <span className="flex h-8 w-8 shrink-0 items-center justify-center rounded-full bg-surface-soft text-muted">
      <IconComponent className="h-3.5 w-3.5" />
    </span>
  );
}

function OnboardingCard({
  icon: IconComponent,
  title,
  body,
  to,
  cta,
  variant = 'primary',
}: {
  icon: Icon;
  title: string;
  body: string;
  to: string;
  cta: string;
  variant?: 'primary' | 'secondary';
}) {
  return (
    <Card className="flex flex-col p-5">
      <span className="flex h-9 w-9 items-center justify-center rounded bg-surface-soft text-muted">
        <IconComponent className="h-4 w-4" weight="bold" />
      </span>
      <h3 className="mt-3.5 font-display text-[0.9375rem] font-semibold text-ink">{title}</h3>
      <p className="mt-1.5 text-[0.8125rem] leading-6 text-muted">{body}</p>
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

function FreeOnboarding({ account }: { account: AccountResponse }) {
  const price = account.checkout.price || 'GH₵29';
  return (
    <div className="space-y-6">
      <PageHeader
        title="Welcome to your workspace"
        description="Run an assessment against a target you are authorized to test. Posture, findings and coverage appear here once scans are saved to your account."
      />

      <LockedNotice
        title="Free preview workspace"
        body={`One limited check every 24 hours (headers and cookies), with one visible finding per report. Business unlocks all modules, full evidence, exports and API access for ${price}/mo.`}
      >
        <ButtonLink to="/checkout/business" size="sm">
          Upgrade
        </ButtonLink>
      </LockedNotice>

      <div className="grid gap-4 md:grid-cols-3">
        <OnboardingCard
          icon={Plus}
          title="Run your first assessment"
          body="Enter a public target you own or are authorized to test. Signed-in assessments are saved here automatically."
          to="/account/new"
          cta="New assessment"
        />
        <OnboardingCard
          icon={Globe}
          title="Browse the module catalog"
          body="See exactly which checks run for each profile before you commit to a scan."
          to="/modules"
          cta="View modules"
          variant="secondary"
        />
        <OnboardingCard
          icon={ShieldCheck}
          title="What Business adds"
          body="A subscription upgrades every report you generate: full evidence, exports and API access."
          to="/pricing"
          cta="Compare plans"
          variant="secondary"
        />
      </div>
    </div>
  );
}

function OverviewSkeleton() {
  return (
    <div className="space-y-4" role="status" aria-label="Loading dashboard">
      <div className="h-16 animate-pulse rounded-lg border border-line bg-surface" />
      <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
        {[0, 1, 2, 3].map((item) => (
          <div key={item} className="h-28 animate-pulse rounded-lg border border-line bg-surface" />
        ))}
      </div>
      <div className="grid gap-4 xl:grid-cols-[1.5fr_0.8fr]">
        <div className="h-72 animate-pulse rounded-lg border border-line bg-surface" />
        <div className="h-72 animate-pulse rounded-lg border border-line bg-surface" />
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
        className="mt-2 text-[0.8125rem] font-semibold text-red-800 underline underline-offset-2 dark:text-red-200"
      >
        Retry
      </button>
    </Notice>
  );
}

export function AccountOverviewPage() {
  const { account } = useAccount();
  const [days, setDays] = useState(30);
  const subscriber = account.entitlements.subscriber || account.entitlements.staff;
  const hasReports = account.reports_total > 0;

  const analyticsQuery = useQuery({
    queryKey: ['account-analytics', days],
    queryFn: () => api.accountAnalytics(days),
    enabled: subscriber || hasReports,
    staleTime: 60_000,
  });
  const analytics = analyticsQuery.data;

  if (!subscriber && !hasReports) return <FreeOnboarding account={account} />;
  if (analyticsQuery.isLoading) return <OverviewSkeleton />;
  if (!analytics) {
    return <AnalyticsError retry={() => void analyticsQuery.refetch()} />;
  }

  const summary = analytics.summary;
  const priorityFindings = analytics.findings.slice(0, 5);
  const topTargets = analytics.targets.slice(0, 5);
  const severityTotal = Object.values(analytics.severity_counts).reduce((sum, count) => sum + count, 0);
  const coverage = summary.coverage_percent;
  const reports = account.reports;
  const subscription = account.subscription;
  const planName = getPlanName(account);
  const billingActive = hasBillingPlan(account);
  const scanDelta = summary.scans_in_period - analytics.comparison.scans_previous;
  const postureScore = analytics.posture.score;

  return (
    <div className="space-y-5">
      <PageHeader
        title="Dashboard"
        description={
          summary.targets_total
            ? `${summary.targets_total} target${summary.targets_total === 1 ? '' : 's'} tracked. Latest scan ${summary.latest_scan_at ? formatRelative(summary.latest_scan_at) : '—'}.`
            : 'Run your first assessment to populate the workspace.'
        }
        actions={
          <>
            <div className="inline-flex rounded border border-line bg-surface p-0.5" aria-label="Analytics period">
              {[30, 90].map((value) => (
                <button
                  key={value}
                  type="button"
                  onClick={() => setDays(value)}
                  className={cn(
                    'h-8 rounded px-2.5 text-[0.8125rem] font-medium transition',
                    days === value ? 'bg-ink text-white' : 'text-muted hover:text-ink',
                  )}
                >
                  {value}d
                </button>
              ))}
            </div>
            <ButtonLink to="/account/new" size="sm">
              <Plus className="h-3.5 w-3.5" weight="bold" />
              New assessment
            </ButtonLink>
          </>
        }
      />

      {!subscriber ? (
        <LockedNotice
          title="Free preview workspace"
          body={`Reports are limited to one visible finding and two modules. Business unlocks full coverage for ${account.checkout.price || 'GH₵29'}/mo.`}
        />
      ) : null}

      <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
        <StatCard
          label="Security posture"
          value={postureScore === null ? '—' : postureScore}
          detail={
            analytics.posture.grade
              ? `${analytics.posture.label} · grade ${analytics.posture.grade}`
              : analytics.posture.label
          }
          icon={ShieldCheck}
          accent
        />
        <StatCard
          label="Active findings"
          value={severityTotal}
          detail={
            summary.targets_total
              ? `across ${summary.targets_total} target${summary.targets_total === 1 ? '' : 's'}`
              : 'no targets yet'
          }
          icon={Crosshair}
        />
        <StatCard
          label="Coverage"
          value={coverage === null ? '—' : `${coverage}%`}
          detail={coverage === null ? 'available after first scan' : 'requested modules completed'}
          icon={Gauge}
        />
        <StatCard
          label="API requests"
          value={summary.api_requests.toLocaleString()}
          detail={`${summary.active_keys} active key${summary.active_keys === 1 ? '' : 's'} · monthly limit ${account.limits.monthly_requests.toLocaleString()}`}
          icon={Key}
        />
      </div>

      <div className="grid gap-4 xl:grid-cols-[minmax(0,1.55fr)_minmax(260px,0.85fr)]">
        <Card className="p-5">
          <div className="flex items-center justify-between gap-3">
            <div className="flex items-center gap-2">
              <ChartLineUp className="h-4 w-4 text-muted" weight="bold" />
              <h2 className="font-display text-[0.9375rem] font-semibold text-ink">Scan activity</h2>
            </div>
            <span className="text-[0.8125rem] text-muted">
              Last {days} days
              {scanDelta !== 0
                ? ` · ${scanDelta > 0 ? '+' : ''}${scanDelta} scans vs previous period`
                : ''}
            </span>
          </div>
          <div className="mt-3">
            <TrendChart data={analytics.trend} />
          </div>
        </Card>

        <Card>
          <CardHeader
            icon={Crosshair}
            title="Priority fixes"
            href="/account/findings"
          />
          {priorityFindings.length ? (
            <div className="divide-y divide-line">
              {priorityFindings.map((finding) => (
                <Link
                  key={finding.check_id}
                  to={`/runs/${finding.run_id}`}
                  className="group flex items-start gap-2.5 px-5 py-3 transition hover:bg-surface-soft/50"
                >
                  <SeverityBadge severity={finding.severity} className="mt-0.5 shrink-0 px-2 py-0.5 text-[0.6875rem]" />
                  <div className="min-w-0 flex-1">
                    <p className="truncate text-[0.8125rem] font-medium text-ink group-hover:text-brand-600">
                      {finding.title}
                    </p>
                    <p className="mt-0.5 truncate text-[0.8125rem] text-muted">
                      {finding.module_name} · {finding.asset_count} asset{finding.asset_count === 1 ? '' : 's'}
                    </p>
                  </div>
                  <ArrowUpRight className="mt-0.5 h-3.5 w-3.5 shrink-0 text-muted" />
                </Link>
              ))}
            </div>
          ) : (
            <EmptyState
              icon={FileMagnifyingGlass}
              title={summary.reports_total ? 'No active findings' : 'No findings yet'}
              body={
                summary.reports_total
                  ? 'The latest scans have no active warnings or failures.'
                  : 'Run an assessment to see prioritized fixes here.'
              }
            />
          )}
        </Card>
      </div>

      <div className="grid gap-4 xl:grid-cols-[1.3fr_1fr]">
        <Card>
          <CardHeader icon={Globe} title="Targets" href="/account/assets" linkLabel="All assets" />
          {topTargets.length ? (
            <div className="overflow-x-auto">
              <table className="w-full border-collapse text-left">
                <caption className="sr-only">Latest assessment result per tracked target</caption>
                <thead className="border-b border-line bg-surface-soft/60">
                  <tr>
                    <th scope="col" className="px-5 py-2.5 text-[0.75rem] font-semibold text-muted">Target</th>
                    <th scope="col" className="px-3 py-2.5 text-[0.75rem] font-semibold text-muted">Risk</th>
                    <th scope="col" className="px-3 py-2.5 text-[0.75rem] font-semibold text-muted">Findings</th>
                    <th scope="col" className="px-3 py-2.5 text-[0.75rem] font-semibold text-muted">Coverage</th>
                    <th scope="col" className="px-5 py-2.5 text-right text-[0.75rem] font-semibold text-muted">Last scan</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-line">
                  {topTargets.map((target) => (
                    <tr key={target.host} className="transition hover:bg-surface-soft/40">
                      <td className="max-w-[220px] px-5 py-3">
                        <Link
                          to={`/runs/${target.run_id}`}
                          className="block truncate text-[0.8125rem] font-medium text-ink hover:text-brand-600"
                        >
                          {target.host}
                        </Link>
                        <p className="mt-0.5 text-[0.8125rem] text-muted">
                          {target.scans} scan{target.scans === 1 ? '' : 's'}
                        </p>
                      </td>
                      <td className="px-3 py-3">
                        <RiskBadge risk={target.risk} className="px-2 py-1 text-[0.6875rem]" />
                      </td>
                      <td className="px-3 py-3">
                        <p className="text-[0.8125rem] font-semibold text-ink">{target.findings}</p>
                        <div className="mt-1.5 w-16">
                          <SeveritySplit counts={target.severity_counts} compact />
                        </div>
                      </td>
                      <td className="px-3 py-3 text-[0.8125rem] font-medium text-ink">
                        {target.coverage === null ? '—' : `${target.coverage}%`}
                      </td>
                      <td className="whitespace-nowrap px-5 py-3 text-right text-[0.8125rem] text-muted">
                        {formatRelative(target.last_scan)}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <EmptyState
              icon={Globe}
              title="No targets yet"
              body="Your first saved assessment creates a target here."
            />
          )}
        </Card>

        <Card>
          <CardHeader
            icon={FileMagnifyingGlass}
            title="Recent reports"
            href="/account/reports"
            action={
              <ButtonLink to="/account/new" variant="secondary" size="sm" className="hidden sm:inline-flex">
                <Plus className="h-3.5 w-3.5" weight="bold" />
                New
              </ButtonLink>
            }
          />
          {reports.length ? (
            <div className="divide-y divide-line">
              {reports.slice(0, 4).map((report) => (
                <Link
                  key={report.id}
                  to={`/runs/${report.id}`}
                  className="flex items-center justify-between gap-3 px-5 py-3 transition hover:bg-surface-soft/50"
                >
                  <div className="flex min-w-0 items-center gap-3">
                    <span className="flex h-8 w-8 shrink-0 items-center justify-center rounded bg-surface-soft text-[0.8125rem] font-semibold text-muted">
                      {targetHostname(report.target).charAt(0).toUpperCase() || 'V'}
                    </span>
                    <div className="min-w-0">
                      <p className="truncate text-[0.8125rem] font-medium text-ink">
                        {targetHostname(report.target)}
                      </p>
                      <p className="mt-0.5 text-[0.8125rem] text-muted">
                        {formatRelative(report.created_at)} · {report.findings ?? 0} findings
                      </p>
                    </div>
                  </div>
                  {report.risk ? (
                    <RiskBadge risk={report.risk} className="shrink-0 px-2 py-1 text-[0.6875rem]" />
                  ) : null}
                </Link>
              ))}
            </div>
          ) : (
            <EmptyState
              icon={FileMagnifyingGlass}
              title="No saved reports"
              body="Sign in when you scan and the report will appear here."
            />
          )}
        </Card>
      </div>

      <div className="grid gap-4 xl:grid-cols-[1fr_0.55fr]">
        <Card>
          <CardHeader icon={Clock} title="Activity" description="Scans, billing and API events" />
          {analytics.activity.length ? (
            <div className="divide-y divide-line">
              {analytics.activity.slice(0, 6).map((item) => (
                <Link
                  key={item.id}
                  to={item.href}
                  className="flex items-start gap-3 px-5 py-3 transition hover:bg-surface-soft/50"
                >
                  <ActivityGlyph type={item.type} />
                  <div className="min-w-0 flex-1">
                    <p className="truncate text-[0.8125rem] font-medium text-ink">{item.title}</p>
                    <p className="mt-0.5 truncate text-[0.8125rem] text-muted">{item.detail}</p>
                  </div>
                  <span className="shrink-0 text-[0.8125rem] text-muted">{formatRelative(item.at)}</span>
                </Link>
              ))}
            </div>
          ) : (
            <EmptyState
              icon={FileMagnifyingGlass}
              title="No activity yet"
              body="Activity from reports, billing and keys will appear here."
            />
          )}
        </Card>

        <Card className="p-5">
          <div className="flex items-center justify-between gap-3">
            <div className="flex items-center gap-2">
              <CreditCard className="h-4 w-4 text-muted" weight="bold" />
              <h2 className="font-display text-[0.9375rem] font-semibold text-ink">Plan &amp; usage</h2>
            </div>
            <span
              className={cn(
                'rounded px-2 py-0.5 text-[0.75rem] font-medium',
                billingActive
                  ? 'bg-emerald-50 text-emerald-700 dark:bg-emerald-500/10 dark:text-emerald-300'
                  : 'bg-surface-soft text-muted',
              )}
            >
              {billingActive ? subscription?.status ?? 'Active' : account.entitlements.staff ? 'Staff' : 'Free'}
            </span>
          </div>
          <p className="mt-3 font-display text-[1.125rem] font-semibold tracking-tight text-ink">{planName}</p>
          <p className="mt-1 text-[0.8125rem] leading-5 text-muted">
            {account.entitlements.subscriber && subscription
              ? `${subscription.currency} ${subscription.monthly_amount}/mo · ${
                  subscription.cancel_at_period_end ? 'ends' : 'renews'
                } ${formatDay(subscription.current_period_end)}`
              : 'Limited preview · 1 check per day'}
          </p>
          <div className="mt-4">
            <div className="flex items-center justify-between gap-2 text-[0.8125rem] font-medium text-muted">
              <span>API requests</span>
              <span className="tabular-nums">
                {summary.api_requests.toLocaleString()} / {account.limits.monthly_requests.toLocaleString()}
              </span>
            </div>
            <div className="mt-1.5 h-1.5 overflow-hidden rounded-full bg-surface-soft">
              <div
                className="h-full rounded-full bg-brand-500"
                style={{
                  width: `${
                    account.limits.monthly_requests
                      ? Math.min(100, (summary.api_requests / account.limits.monthly_requests) * 100)
                      : 0
                  }%`,
                }}
              />
            </div>
          </div>
          <div className="mt-4 grid grid-cols-2 gap-2">
            <ButtonLink to="/account/billing" variant="secondary" size="sm">
              Billing
            </ButtonLink>
            <ButtonLink to="/account/api" variant="secondary" size="sm">
              API keys
            </ButtonLink>
          </div>
        </Card>
      </div>

      <p className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[0.8125rem] text-muted">
        <span>Analytics generated {formatRelative(analytics.generated_at)}</span>
        {summary.history_truncated ? <span>· Using the latest 1,000 reports</span> : null}
      </p>
    </div>
  );
}
