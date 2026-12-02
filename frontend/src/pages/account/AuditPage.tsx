import { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { api } from '../../lib/api';
import { cn, formatDate, formatRelative } from '../../lib/utils';
import { Button } from '../../components/ui/Button';
import { Card, EmptyState, PageHeader } from '../../components/account/Cards';
import { AccountLoading } from './AccountLoading';
import { DashboardIcon, type DashboardIconName } from '../../components/account/DashboardIcon';
import { SearchInput } from '../../components/SearchInput';

const PAGE_SIZE = 50;

const actionLabels: Record<string, string> = {
  run_started: 'Run started',
  run_completed: 'Run completed',
  run_failed: 'Run failed',
  scan_scheduled: 'Scan scheduled',
  scan_executed: 'Scheduled scan ran',
  exception_added: 'Exception added',
  exception_removed: 'Exception revoked',
  report_exported: 'Report exported',
  api_key_created: 'API key created',
  api_key_revoked: 'API key revoked',
  subscription_changed: 'Subscription changed',
  sso_login: 'SSO login',
  sso_logout: 'SSO logout',
  setting_changed: 'Setting changed',
  webhook_delivered: 'Webhook delivered',
  webhook_failed: 'Webhook delivery failed',
};

const resourceLabels: Record<string, string> = {
  run: 'run',
  scan_schedule: 'schedule',
  exception: 'exception',
  report: 'report',
  api_key: 'api key',
  subscription: 'subscription',
  user: 'account',
  sso_connection: 'SSO',
  setting: 'setting',
  webhook_delivery: 'webhook',
  asset: 'asset',
};

const inputClass =
  'h-9 w-full rounded-sm border border-line bg-surface px-3 text-[0.8125rem] text-ink outline-none transition focus:border-brand-400 focus:ring-2 focus:ring-brand-500/15';

export function AuditPage() {
  const [offset, setOffset] = useState(0);
  const [needle, setNeedle] = useState('');

  const auditQuery = useQuery({
    queryKey: ['account-audit', offset],
    queryFn: () => api.accountAudit(PAGE_SIZE, offset),
    staleTime: 30_000,
  });

  const events = auditQuery.data?.events ?? [];
  const filtered = events.filter((event) => {
    if (!needle.trim()) return true;
    const text = needle.trim().toLowerCase();
    return (
      event.action.includes(text) ||
      (event.resource_type ?? '').includes(text) ||
      (event.resource_id ?? '').toLowerCase().includes(text)
    );
  });

  if (auditQuery.isLoading) return <AccountLoading label="Loading audit log" />;

  if (auditQuery.isError) {
    return (
      <div className="space-y-5">
        <PageHeader title="Audit log" description="A record of every consequential action on your account." />
        <EmptyState
          title="Audit log unavailable"
          body="We couldn't load the audit trail. It may require an active subscription."
        />
      </div>
    );
  }

  return (
    <div className="space-y-5">
      <PageHeader title="Audit log" description="A record of every consequential action on your account." />

      <Card>
        <div className="flex flex-col gap-3 border-b border-line p-4 sm:flex-row sm:items-center sm:justify-between">
          <SearchInput className="sm:max-w-xs" value={needle} onChange={setNeedle} placeholder="Search actions or resources" label="Search audit log" />
          <span className="text-[0.78rem] text-muted">
            {auditQuery.data?.total ?? 0} event{(auditQuery.data?.total ?? 0) === 1 ? '' : 's'}, page{' '}
            {Math.floor(offset / PAGE_SIZE) + 1}
          </span>
        </div>

        {filtered.length ? (
          <div className="px-4 py-2">
            {groupByDay(filtered).map(([day, events]) => (
              <section key={day} className="py-3">
                <h3 className="mb-2 text-[0.75rem] font-semibold text-muted">{day}</h3>
                <ol className="relative ml-4 border-l border-line">
                  {events.map((event) => {
                    const label = actionLabels[event.action] ?? event.action.replace(/_/g, ' ');
                    const resource = resourceLabels[event.resource_type] ?? event.resource_type;
                    const failed = /failed|revoked/.test(event.action);
                    return (
                      <li key={event.id} className="relative pb-3 pl-6 last:pb-0">
                        <span
                          className="absolute -left-[13px] top-0 flex size-6 items-center justify-center rounded-full border border-line bg-surface"
                          style={failed ? { color: 'var(--severity-high)' } : { color: 'var(--brand-500)' }}
                          aria-hidden="true"
                        >
                          <DashboardIcon name={resourceIcon[event.resource_type] ?? 'ClockCounterClockwise'} weight="duotone" className="h-3.5 w-3.5" />
                        </span>
                        <div className="flex flex-col gap-0.5 sm:flex-row sm:items-baseline sm:justify-between sm:gap-3">
                          <p className="text-[0.84rem] font-medium text-ink">{label}</p>
                          <time dateTime={event.created_at} title={formatDate(event.created_at)} className="shrink-0 text-[0.74rem] text-muted">
                            {new Date(event.created_at).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}
                          </time>
                        </div>
                        <p className="mt-0.5 truncate text-[0.74rem] text-muted">
                          <span className="capitalize">{resource}</span>
                          {event.resource_id ? <span className="font-mono"> {event.resource_id}</span> : null}
                          {event.ip ? <span> from {event.ip}</span> : null}
                        </p>
                      </li>
                    );
                  })}
                </ol>
              </section>
            ))}
          </div>
        ) : (
          <EmptyState
            art={needle ? 'search' : 'audit'}
            title={needle ? 'No events match that search' : 'No audit events yet'}
            body={
              needle
                ? 'Try a different action or resource name.'
                : 'Actions like exports, exceptions and scheduled scans will appear here as you use VulnCult.'
            }
          />
        )}

        {(auditQuery.data?.total ?? 0) > PAGE_SIZE ? (
          <div className="flex items-center justify-between gap-2 border-t border-line px-4 py-3">
            <Button variant="secondary" size="sm" disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - PAGE_SIZE))}>
              Previous
            </Button>
            <Button
              variant="secondary"
              size="sm"
              disabled={offset + PAGE_SIZE >= (auditQuery.data?.total ?? 0)}
              onClick={() => setOffset(offset + PAGE_SIZE)}
            >
              Next
            </Button>
          </div>
        ) : null}
      </Card>
    </div>
  );
}

const resourceIcon: Record<string, DashboardIconName> = {
  run: 'Scan',
  scan_schedule: 'CalendarDots',
  exception: 'ShieldSlash',
  report: 'DownloadSimple',
  api_key: 'Key',
  subscription: 'Receipt',
  user: 'UserCircle',
  sso_connection: 'LockKey',
  setting: 'GearSix',
  webhook_delivery: 'PlugsConnected',
  asset: 'Crosshair',
};

function groupByDay<T extends { created_at: string }>(events: T[]): [string, T[]][] {
  const today = new Date();
  const key = (d: Date) => d.toDateString();
  const yesterday = new Date(today);
  yesterday.setDate(today.getDate() - 1);
  const label = (d: Date) =>
    key(d) === key(today)
      ? 'Today'
      : key(d) === key(yesterday)
        ? 'Yesterday'
        : new Intl.DateTimeFormat('en-GB', { weekday: 'long', day: 'numeric', month: 'long' }).format(d);
  const groups = new Map<string, T[]>();
  for (const event of events) {
    const name = label(new Date(event.created_at));
    groups.set(name, [...(groups.get(name) ?? []), event]);
  }
  return [...groups.entries()];
}
