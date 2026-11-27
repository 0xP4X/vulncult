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
import {
  Card,
  CardHeader,
  EmptyState,
  LockedNotice,
  Notice,
  PageHeader,
  StatCard,
} from '../../components/account/Cards';
import { PostureGauge, TrendChart } from './AccountCharts';
import { AccountLoading } from './AccountLoading';

function FreeOnboarding({ account }: { account: AccountResponse }) {
  const price = account.checkout.price || 'GH₵29';
  return (
    <div className="space-y-6">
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

      <div className="grid gap-4 md:grid-cols-3">
        <OnboardingCard
          title="Run an assessment"
          body="Test a target you own or are authorized to assess."
          to="/account/new"
          cta="New assessment"
        />
        <OnboardingCard
          title="Browse modules"
          body="See which checks run for each profile."
          to="/modules"
          cta="View modules"
          variant="secondary"
        />
        <OnboardingCard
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

function OnboardingCard({
  title,
  body,
  to,
  cta,
  variant = 'primary',
}: {
  title: string;
  body: string;
  to: string;
  cta: string;
  variant?: 'primary' | 'secondary';
}) {
  return (
    <Card className="flex flex-col p-5">
      <h3 className="text-[0.95rem] font-semibold text-ink">{title}</h3>
      <p className="mt-2 text-[0.8rem] leading-5 text-muted">{body}</p>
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
    <div className="space-y-5" role="status" aria-label="Loading dashboard">
      <div className="h-16 animate-pulse rounded-sm border border-line bg-surface" />
      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        {[0, 1, 2, 3].map((item) => (
          <div key={item} className="h-28 animate-pulse rounded-sm border border-line bg-surface" />
        ))}
      </div>
      <div className="grid gap-5 xl:grid-cols-2">
        <div className="h-72 animate-pulse rounded-sm border border-line bg-surface" />
        <div className="h-72 animate-pulse rounded-sm border border-line bg-surface" />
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

  return (
    <div className="space-y-6">
      <PageHeader
        title="Dashboard"
        description={
          summary.targets_total
            ? `${summary.targets_total} target${summary.targets_total === 1 ? '' : 's'} · ${planName}`
            : 'Run your first assessment.'
        }
        actions={
          <>
            <div className="inline-flex rounded-sm border border-line bg-surface p-0.5" aria-label="Analytics period">
              {[30, 90].map((value) => (
                <button
                  key={value}
                  type="button"
                  onClick={() => setDays(value)}
                  className={cn(
                    'h-8 rounded-sm px-3 text-[0.8rem] font-medium transition',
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

      <div className="grid gap-px overflow-hidden rounded-sm border border-line bg-line sm:grid-cols-2 xl:grid-cols-4">
        <StatCard
          label="Security posture"
          value={postureScore === null ? '—' : postureScore}
          detail={
            analytics.posture.grade
              ? `${analytics.posture.label} · ${analytics.posture.grade}`
              : analytics.posture.label
          }
          accent
        />
        <StatCard
          label="Active findings"
          value={severityTotal}
          detail={summary.targets_total ? `${summary.targets_total} target${summary.targets_total === 1 ? '' : 's'}` : '—'}
        />
        <StatCard
          label="Coverage"
          value={coverage === null ? '—' : `${coverage}%`}
          detail={coverage === null ? 'No data' : 'Modules complete'}
        />
        <StatCard
          label="API usage"
          value={summary.api_requests.toLocaleString()}
          detail={`${summary.active_keys} key${summary.active_keys === 1 ? '' : 's'} · limit ${account.limits.monthly_requests.toLocaleString()}`}
          meter={{ value: summary.api_requests, max: account.limits.monthly_requests }}
        />
      </div>

      <Card className="p-5">
        <div className="flex items-center justify-between gap-3">
          <h2 className="text-[0.95rem] font-semibold text-ink">Scan activity</h2>
          <span className="text-[0.8rem] text-muted">
            Last {days} days
            {scanDelta !== 0 ? ` · ${scanDelta > 0 ? '+' : ''}${scanDelta} vs prior` : ''}
          </span>
        </div>
        <div className="mt-4">
          <TrendChart data={analytics.trend} />
        </div>
      </Card>

      <div className="grid gap-5 xl:grid-cols-2">
        <Card>
          <CardHeader title="Priority fixes" href="/account/findings" linkLabel="All findings" />
          {priorityFindings.length ? (
            <div className="divide-y divide-line">
              {priorityFindings.map((finding) => (
                <Link
                  key={finding.check_id}
                  to={`/runs/${finding.run_id}`}
                  className="group flex items-start gap-3 px-5 py-3.5 transition hover:bg-surface-soft/50"
                >
                  <SeverityBadge severity={finding.severity} className="mt-0.5 shrink-0 px-2 py-0.5 text-[0.7rem]" />
                  <div className="min-w-0 flex-1">
                    <p className="truncate text-[0.85rem] font-medium text-ink group-hover:text-brand-600">
                      {finding.title}
                    </p>
                    <p className="mt-0.5 truncate text-[0.8rem] text-muted">
                      {finding.module_name} · {finding.asset_count} asset{finding.asset_count === 1 ? '' : 's'}
                    </p>
                  </div>
                </Link>
              ))}
            </div>
          ) : (
            <EmptyState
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
            title="Recent reports"
            href="/account/reports"
            action={
              <ButtonLink to="/account/new" variant="secondary" size="sm" className="hidden sm:inline-flex">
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
                  className="flex items-center justify-between gap-3 px-5 py-3.5 transition hover:bg-surface-soft/50"
                >
                  <div className="flex min-w-0 items-center gap-3">
                    <span className="flex h-8 w-8 shrink-0 items-center justify-center rounded-sm bg-surface-soft text-[0.85rem] font-semibold text-muted">
                      {targetHostname(report.target).charAt(0).toUpperCase() || 'V'}
                    </span>
                    <div className="min-w-0">
                      <p className="truncate text-[0.85rem] font-medium text-ink">
                        {targetHostname(report.target)}
                      </p>
                      <p className="mt-0.5 text-[0.8rem] text-muted">
                        {formatRelative(report.created_at)} · {report.findings ?? 0} findings
                      </p>
                    </div>
                  </div>
                  {report.risk ? (
                    <RiskBadge risk={report.risk} className="shrink-0 px-2 py-1 text-[0.7rem]" />
                  ) : null}
                </Link>
              ))}
            </div>
          ) : (
            <EmptyState
              title="No saved reports"
              body="Sign in when you scan and the report will appear here."
            />
          )}
        </Card>
      </div>
    </div>
  );
}