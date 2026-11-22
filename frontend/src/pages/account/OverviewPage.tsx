import { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Link } from 'react-router-dom';
import {
  ArrowUpRight,
  ChartLineUp,
  Crosshair,
  FileMagnifyingGlass,
  Gauge,
  Globe,
  Key,
  Plus,
  ShieldCheck,
} from '@phosphor-icons/react';
import type { Icon } from '@phosphor-icons/react';
import { api } from '../../lib/api';
import type { AccountResponse } from '../../lib/types';
import { cn, formatRelative, getPlanName, targetHostname } from '../../lib/utils';
import { useAccount } from './AccountLayout';
import { ButtonLink } from '../../components/ui/Button';
import { RiskBadge, SeverityBadge } from '../../components/ui/Badge';
import { Breadcrumb } from '../../components/ui/Breadcrumb';
import { Container } from '../../components/ui/Container';
import {
  Card,
  CardHeader,
  EmptyState,
  LockedNotice,
  Notice,
  PageHeader,
  StatCard,
} from '../../components/account/Cards';
import { TrendChart } from './AccountCharts';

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
    <div className="space-y-5">
      <PageHeader
        title="Dashboard"
        description="Run an assessment against a target you are authorized to test."
      />

      <LockedNotice
        title="Free preview"
        body={`One scan per day, one visible finding. Business unlocks full reports for ${price}/mo.`}
      >
        <ButtonLink to="/checkout/business" size="sm">
          Upgrade
        </ButtonLink>
      </LockedNotice>

      <div className="grid gap-3 md:grid-cols-3">
        <OnboardingCard
          icon={Plus}
          title="Run an assessment"
          body="Test a target you own or are authorized to assess."
          to="/account/new"
          cta="New assessment"
        />
        <OnboardingCard
          icon={Globe}
          title="Browse modules"
          body="See which checks run for each profile."
          to="/modules"
          cta="View modules"
          variant="secondary"
        />
        <OnboardingCard
          icon={ShieldCheck}
          title="Compare plans"
          body="Full evidence, exports, and API access."
          to="/pricing"
          cta="Pricing"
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
      <div className="grid gap-4 xl:grid-cols-2">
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
  const severityTotal = Object.values(analytics.severity_counts).reduce((sum, count) => sum + count, 0);
  const coverage = summary.coverage_percent;
  const reports = account.reports;
  const planName = getPlanName(account);
  const scanDelta = summary.scans_in_period - analytics.comparison.scans_previous;
  const postureScore = analytics.posture.score;

  return (
    <div className="space-y-5">
      <Breadcrumb
        items={[
          { label: 'Dashboard', current: true },
        ]}
      />
      <PageHeader
        title="Dashboard"
        description={
          summary.targets_total
            ? `${summary.targets_total} target${summary.targets_total === 1 ? '' : 's'} · ${planName}`
            : 'Run your first assessment.'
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
                    days === value
                      ? 'bg-brand-500 text-white'
                      : 'text-muted hover:text-ink dark:hover:text-ink',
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
          title="Free preview"
          body={`One finding visible. Business unlocks full reports for ${account.checkout.price || 'GH₵29'}/mo.`}
        />
      ) : null}

      <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
        <StatCard
          label="Security posture"
          value={postureScore === null ? '—' : postureScore}
          detail={
            analytics.posture.grade
              ? `${analytics.posture.label} · ${analytics.posture.grade}`
              : analytics.posture.label
          }
          icon={ShieldCheck}
          accent
        />
        <StatCard
          label="Active findings"
          value={severityTotal}
          detail={summary.targets_total ? `${summary.targets_total} target${summary.targets_total === 1 ? '' : 's'}` : '—'}
          icon={Crosshair}
        />
        <StatCard
          label="Coverage"
          value={coverage === null ? '—' : `${coverage}%`}
          detail={coverage === null ? 'No data' : 'Modules complete'}
          icon={Gauge}
        />
        <StatCard
          label="API usage"
          value={summary.api_requests.toLocaleString()}
          detail={`${summary.active_keys} key${summary.active_keys === 1 ? '' : 's'} · limit ${account.limits.monthly_requests.toLocaleString()}`}
          icon={Key}
          meter={{ value: summary.api_requests, max: account.limits.monthly_requests }}
        />
      </div>

      <Card className="p-5">
        <div className="flex items-center justify-between gap-3">
          <div className="flex items-center gap-2">
            <ChartLineUp className="h-4 w-4 text-muted" weight="bold" />
            <h2 className="font-display text-[0.9375rem] font-semibold text-ink">Scan activity</h2>
          </div>
          <span className="text-[0.8125rem] text-muted">
            Last {days} days
            {scanDelta !== 0 ? ` · ${scanDelta > 0 ? '+' : ''}${scanDelta} vs prior` : ''}
          </span>
        </div>
        <div className="mt-3">
          <TrendChart data={analytics.trend} />
        </div>
      </Card>

      <div className="grid gap-4 xl:grid-cols-2">
        <Card>
          <CardHeader icon={Crosshair} title="Priority fixes" href="/account/findings" linkLabel="All findings" />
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
              {reports.slice(0, 5).map((report) => (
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
    </div>
  );
}
