import { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { MagnifyingGlass, Scroll } from '@phosphor-icons/react';
import { api } from '../../lib/api';
import { cn, formatDate, formatRelative } from '../../lib/utils';
import { Button } from '../../components/ui/Button';
import { Breadcrumb } from '../../components/ui/Breadcrumb';
import { Card, EmptyState, PageHeader } from '../../components/account/Cards';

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
  'h-9 w-full rounded border border-line bg-surface px-3 text-[0.8125rem] text-ink outline-none transition focus:border-brand-400 focus:ring-4 focus:ring-brand-500/10';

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

  if (auditQuery.isLoading) {
    return (
      <div className="flex h-64 items-center justify-center rounded border border-line bg-surface">
        <span className="h-5 w-5 animate-spin rounded-full border-2 border-brand-500 border-t-transparent" />
      </div>
    );
  }

  if (auditQuery.isError) {
    return (
      <div className="space-y-5">
        <PageHeader
          title="Audit log"
          description="A record of every consequential action on your account."
        />
        <EmptyState
          icon={Scroll}
          title="Audit log unavailable"
          body="We couldn't load the audit trail. It may require an active subscription."
        />
      </div>
    );
  }

  return (
    <div className="space-y-5">
      <Breadcrumb
        items={[
          { label: 'Audit log', current: true },
        ]}
      />
      <PageHeader
        title="Audit log"
        description="A record of every consequential action on your account."
      />

      <Card>
        <div className="flex flex-col gap-3 border-b border-line p-4 sm:flex-row sm:items-center sm:justify-between">
          <label className="relative block min-w-0 flex-1 sm:max-w-xs">
            <MagnifyingGlass className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-muted" />
            <input
              value={needle}
              onChange={(event) => setNeedle(event.target.value)}
              placeholder="Search actions or resources"
              aria-label="Search audit log"
              className={`${inputClass} pl-9`}
            />
          </label>
          <span className="text-[0.78rem] text-muted">
            {auditQuery.data?.total ?? 0} event{(auditQuery.data?.total ?? 0) === 1 ? '' : 's'} · page{' '}
            {Math.floor(offset / PAGE_SIZE) + 1}
          </span>
        </div>

        {filtered.length ? (
          <div className="divide-y divide-line">
            {filtered.map((event) => {
              const label = actionLabels[event.action] ?? event.action;
              const resource = resourceLabels[event.resource_type] ?? event.resource_type;
              return (
                <div
                  key={event.id}
                  className="flex flex-col gap-1.5 px-4 py-3 transition hover:bg-surface-soft/40 sm:flex-row sm:items-center sm:gap-3"
                >
                  <div className="min-w-0 flex-1">
                    <p className="text-[0.84rem] font-semibold text-ink">{label}</p>
                    {event.resource_id ? (
                      <p className="mt-0.5 truncate font-mono text-[0.7rem] text-muted">
                        {resource} · {event.resource_id}
                      </p>
                    ) : (
                      <p className="mt-0.5 text-[0.7rem] text-muted">{resource}</p>
                    )}
                  </div>
                  <div className="shrink-0 text-right">
                    <p className="text-[0.76rem] font-medium text-muted-strong">
                      {formatRelative(event.created_at)}
                    </p>
                    <p className={cn('text-[0.7rem] text-muted')}>{formatDate(event.created_at)}</p>
                  </div>
                </div>
              );
            })}
          </div>
        ) : (
          <EmptyState
            icon={Scroll}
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
            <Button
              variant="secondary"
              size="sm"
              disabled={offset === 0}
              onClick={() => setOffset(Math.max(0, offset - PAGE_SIZE))}
            >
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
