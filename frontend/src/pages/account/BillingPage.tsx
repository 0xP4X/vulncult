import { useEffect, useState } from 'react';
import { useMutation, useQueryClient } from '@tanstack/react-query';
import { useSearchParams } from 'react-router-dom';
import { api } from '../../lib/api';
import type { BillingRecord } from '../../lib/types';
import { cn, formatDay, getPlanName, hasBillingPlan } from '../../lib/utils';
import { useAccount } from './AccountLayout';
import { Button, ButtonLink } from '../../components/ui/Button';
import { Card, CardHeader, EmptyState, Notice, PageHeader } from '../../components/account/Cards';

const cancelReasons = [
  'Too expensive',
  'Missing features I need',
  'Project or assessment finished',
  'Switching to another provider',
  'Other',
];

const planFeatures = [
  'Full assessments without daily limits',
  'All modules and assessment profiles',
  'Full findings, evidence and remediation',
  'PDF and JSON report exports',
  '10,000 API requests per month',
  'Email support',
];

function statusClass(status: string) {
  if (status === 'paid' || status === 'active') {
    return 'bg-emerald-50 text-emerald-700 dark:bg-emerald-500/10 dark:text-emerald-300';
  }
  if (status === 'past_due' || status === 'failed') {
    return 'bg-red-50 text-red-700 dark:bg-red-500/10 dark:text-red-300';
  }
  return 'bg-surface-soft text-muted';
}

function InvoiceRow({ record }: { record: BillingRecord }) {
  return (
    <tr>
      <td className="px-4 py-3">
        <p className="text-[0.8125rem] font-medium text-ink">{record.description || 'Subscription payment'}</p>
        <p className="mt-0.5 font-mono text-[0.75rem] text-muted">{record.reference || `#${record.id}`}</p>
      </td>
      <td className="whitespace-nowrap px-4 py-3 text-[0.8125rem] text-muted">
        {formatDay(record.paid_on || record.issued_on)}
      </td>
      <td className="px-4 py-3">
        <span className={cn('rounded-sm px-2 py-0.5 text-[0.75rem] font-medium', statusClass(record.status))}>
          {record.status}
        </span>
      </td>
      <td className="whitespace-nowrap px-4 py-3 text-right text-[0.8125rem] font-semibold text-ink">
        {record.currency} {record.amount}
      </td>
    </tr>
  );
}

export function BillingPage() {
  const { account, refresh } = useAccount();
  const [searchParams, setSearchParams] = useSearchParams();
  const [cancelOpen, setCancelOpen] = useState(false);
  const [cancelReason, setCancelReason] = useState(cancelReasons[0]);
  const [showAllInvoices, setShowAllInvoices] = useState(false);
  const [error, setError] = useState('');
  const queryClient = useQueryClient();
  const payment = searchParams.get('payment');
  const subscription = account.subscription;
  const subscriber = account.entitlements.subscriber || account.entitlements.staff;
  const billingActive = hasBillingPlan(account);
  const pastDue = subscription?.status === 'past_due';
  const invoiceLimit = 8;
  const invoices = showAllInvoices ? account.billing : account.billing.slice(0, invoiceLimit);
  const planTitle = getPlanName(account);
  let subscriptionSummary =
    'You have preview reports only. Upgrade to unlock full assessments, exports and API access.';
  if (account.entitlements.staff) {
    subscriptionSummary = 'Staff accounts have full platform access without billing.';
  } else if (pastDue && subscription) {
    if (subscription.cancel_at_period_end) {
      subscriptionSummary = `Payment failed. Cancellation is scheduled and access ends ${formatDay(subscription.current_period_end)}.`;
    } else if (subscriber) {
      subscriptionSummary = `Payment failed. Update your payment details to keep access through ${formatDay(subscription.grace_ends_on)}.`;
    } else {
      subscriptionSummary = 'Payment failed and access is paused. Update your payment details to restore Business.';
    }
  } else if (subscriber && subscription) {
    subscriptionSummary = subscription.cancel_at_period_end
      ? `Access continues until ${formatDay(subscription.current_period_end)}. The plan will not renew.`
      : `Full reports, exports and API access are active. The plan renews on ${formatDay(subscription.current_period_end)}.`;
  } else if (billingActive && subscription) {
    subscriptionSummary = `This subscription ended on ${formatDay(subscription.current_period_end)}. Choose Business to continue.`;
  }

  useEffect(() => {
    if (payment !== 'success') return;
    void queryClient.invalidateQueries({ queryKey: ['auth-session'] });
    void queryClient.invalidateQueries({ queryKey: ['account'] });
  }, [payment, queryClient]);

  function dismissPayment() {
    const next = new URLSearchParams(searchParams);
    next.delete('payment');
    next.delete('reference');
    setSearchParams(next, { replace: true });
  }

  const cancel = useMutation({
    mutationFn: () => api.cancelSubscription(cancelReason),
    onSuccess: async () => {
      setCancelOpen(false);
      setError('');
      await refresh();
    },
    onError: (err) => setError(err instanceof Error ? err.message : 'Could not cancel the subscription.'),
  });

  const resume = useMutation({
    mutationFn: api.resumeSubscription,
    onSuccess: async () => {
      setError('');
      await refresh();
    },
    onError: (err) => setError(err instanceof Error ? err.message : 'Could not resume the subscription.'),
  });

  const manage = useMutation({
    mutationFn: api.managePayment,
    onSuccess: (data) => window.location.assign(data.url),
    onError: (err) => setError(err instanceof Error ? err.message : 'Could not open payment management.'),
  });

  return (
    <div className="space-y-6">
      <PageHeader title="Billing" description="Subscription, payment method and invoice history." />

      {payment ? (
        <Notice
          tone={payment === 'success' ? 'success' : 'danger'}
          title={payment === 'success' ? 'Payment received' : 'Payment not completed'}
          action={
            <button type="button" onClick={dismissPayment} className="text-[0.78rem] font-medium text-muted">
              Dismiss
            </button>
          }
        >
          {payment === 'success'
            ? 'Your Business plan is active and entitlements have been refreshed.'
            : 'No subscription was created or changed.'}
        </Notice>
      ) : null}

      {error ? <Notice tone="danger">{error}</Notice> : null}

      {pastDue && subscription ? (
        <Notice
          tone="danger"
          title={subscriber ? 'Your last payment failed' : 'Payment failed and access is paused'}
          action={
            <Button
              variant="secondary"
              size="sm"
              disabled={!subscription.can_manage_payment || manage.isPending}
              onClick={() => manage.mutate()}
            >
              {manage.isPending ? 'Opening Paystack…' : subscriber ? 'Update payment details' : 'Restore access'}
            </Button>
          }
        >
          {subscription.cancel_at_period_end
            ? `Cancellation is scheduled. Access ends ${formatDay(subscription.current_period_end)}.`
            : subscriber
              ? `Update your payment details to keep Business access through ${formatDay(subscription.grace_ends_on)}.`
              : 'Update your payment details to restore Business access.'}
        </Notice>
      ) : null}

      <div className="grid gap-6 xl:grid-cols-[minmax(0,1.2fr)_minmax(280px,0.8fr)]">
        <Card className="p-5 sm:p-6">
          <div className="flex flex-wrap items-start justify-between gap-4">
            <div>
              <p className="text-[0.85rem] font-medium text-muted">Current subscription</p>
              <h2 className="mt-1 text-[1.3rem] font-semibold tracking-normal text-ink">{planTitle}</h2>
              <p className="mt-1.5 max-w-lg text-[0.85rem] leading-5 text-muted">{subscriptionSummary}</p>
            </div>
            <span
              className={cn(
                'rounded-sm px-2.5 py-1 text-[0.75rem] font-medium',
                statusClass(subscription?.status ?? 'free'),
              )}
            >
              {account.entitlements.staff ? 'Staff' : billingActive ? subscription?.status ?? 'Active' : 'Free'}
            </span>
          </div>

          {billingActive && subscription ? (
            <>
              <div className="mt-5 grid gap-4 rounded-sm border border-line bg-surface-soft/50 p-4 sm:grid-cols-3">
                <div>
                  <p className="text-[0.8125rem] text-muted">Monthly price</p>
                  <p className="mt-1 text-[0.9375rem] font-semibold text-ink">
                    {subscription.currency} {subscription.monthly_amount}
                  </p>
                </div>
                <div>
                  <p className="text-[0.8125rem] text-muted">Started</p>
                  <p className="mt-1 text-[0.9375rem] font-semibold text-ink">{formatDay(subscription.started_on)}</p>
                </div>
                <div>
                  <p className="text-[0.8125rem] text-muted">
                    {subscription.cancel_at_period_end ? 'Access ends' : 'Next renewal'}
                  </p>
                  <p className="mt-1 text-[0.9375rem] font-semibold text-ink">
                    {formatDay(subscription.current_period_end)}
                  </p>
                </div>
              </div>

              <PeriodBar end={subscription.current_period_end} ending={subscription.cancel_at_period_end} />

              <div className="mt-5 flex flex-wrap gap-2">
                <Button
                  variant="secondary"
                  size="sm"
                  disabled={!subscription.can_manage_payment || manage.isPending}
                  onClick={() => manage.mutate()}
                >
                  {manage.isPending ? 'Opening Paystack…' : 'Manage payment details'}
                </Button>
                {subscription.cancel_at_period_end ? (
                  subscription.can_resume ? (
                    <Button size="sm" disabled={resume.isPending} onClick={() => resume.mutate()}>
                      {resume.isPending ? 'Resuming…' : 'Resume plan'}
                    </Button>
                  ) : (
                    <span className="inline-flex items-center rounded-sm border border-line px-3 text-[0.8125rem] font-medium text-muted">
                      Cancellation scheduled
                    </span>
                  )
                ) : (
                  <Button
                    variant="secondary"
                    size="sm"
                    disabled={!subscription.can_cancel}
                    onClick={() => setCancelOpen(true)}
                    className="text-red-700 hover:border-red-200 hover:bg-red-50 dark:text-red-300 dark:hover:border-red-500/30 dark:hover:bg-red-500/10"
                  >
                    Cancel subscription
                  </Button>
                )}
                <ButtonLink to="/pricing" variant="ghost" size="sm">
                  Compare plans
                </ButtonLink>
              </div>
              {!subscription.can_manage_payment ? (
                <p className="mt-3 text-[0.8125rem] text-muted">
                  Payment management becomes available after a Paystack subscription is linked.
                </p>
              ) : null}
            </>
          ) : (
            <div className="mt-5 rounded-sm border border-line bg-surface-soft/50 p-4">
              <p className="text-[0.875rem] font-semibold text-ink">
                {account.entitlements.staff
                  ? 'No subscription required'
                  : `Business is ${account.checkout.price || 'GH₵29'} per month`}
              </p>
              <p className="mt-1 text-[0.82rem] leading-5 text-muted">
                Full assessments, all 27 modules, full findings and evidence, PDF/JSON exports, and 10,000 API
                requests per month.
              </p>
              {!account.entitlements.staff ? (
                <ButtonLink to="/checkout/business" size="sm" className="mt-3">
                  Choose Business
                </ButtonLink>
              ) : null}
            </div>
          )}
        </Card>

        <Card className="p-5">
          <h3 className="text-[0.95rem] font-semibold text-ink">Plan includes</h3>
          <ul className="mt-3 space-y-1.5">
            {planFeatures.map((feature) => (
              <li key={feature} className="text-[0.85rem] leading-5 text-muted">
                {feature}
              </li>
            ))}
          </ul>
          <div className="mt-4 border-t border-line pt-3.5">
            <p className="text-[0.8125rem] leading-5 text-muted">
              Payments are processed by Paystack. Receipts are emailed to {account.user.email}.
            </p>
            <a
              href="mailto:security@vulncult.com"
              className="mt-2 inline-flex text-[0.8125rem] font-medium text-brand-600 dark:text-brand-400"
            >
              Billing support
            </a>
          </div>
        </Card>
      </div>

      <Card>
        <CardHeader title="Billing history" description="Invoices and subscription payments." />
        {account.billing.length ? (
          <>
            <div className="overflow-x-auto">
              <table className="w-full border-collapse text-left">
                <caption className="sr-only">Billing history</caption>
                <thead className="border-b border-line bg-surface-soft/60">
                  <tr>
                    <th scope="col" className="px-4 py-2.5 text-[0.75rem] font-semibold text-muted">
                      Description
                    </th>
                    <th scope="col" className="px-4 py-2.5 text-[0.75rem] font-semibold text-muted">
                      Date
                    </th>
                    <th scope="col" className="px-4 py-2.5 text-[0.75rem] font-semibold text-muted">
                      Status
                    </th>
                    <th scope="col" className="px-4 py-2.5 text-right text-[0.75rem] font-semibold text-muted">
                      Amount
                    </th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-line">
                  {invoices.map((record) => (
                    <InvoiceRow key={record.id} record={record} />
                  ))}
                </tbody>
              </table>
            </div>
            {account.billing.length > invoiceLimit ? (
              <div className="flex flex-wrap items-center justify-between gap-3 border-t border-line px-4 py-3">
                <p className="text-[0.8125rem] text-muted">
                  Showing {invoices.length.toLocaleString()} of {account.billing.length.toLocaleString()}
                </p>
                <button
                  type="button"
                  onClick={() => setShowAllInvoices((value) => !value)}
                  className="text-[0.8125rem] font-medium text-brand-600 hover:text-brand-700 dark:text-brand-400"
                >
                  {showAllInvoices ? 'Show fewer' : `Show all ${account.billing.length.toLocaleString()}`}
                </button>
              </div>
            ) : null}
          </>
        ) : (
          <EmptyState
            title="No billing records yet"
            body="A receipt is emailed after each successful payment. Billing history will appear here once a paid invoice is recorded."
          />
        )}
      </Card>

      {cancelOpen && billingActive && subscription ? (
        <div className="fixed inset-0 z-[70] flex items-end justify-center bg-navy-900/50 p-0 sm:items-center sm:p-5">
          <div
            role="dialog"
            aria-modal="true"
            aria-labelledby="cancel-title"
            className="w-full max-w-md rounded-t-sm border border-line bg-surface p-5 sm:rounded-sm sm:p-6"
          >
            <div className="flex items-start justify-between gap-4">
              <div>
                <h3 id="cancel-title" className="text-[1.05rem] font-semibold text-ink">
                  Cancel Business?
                </h3>
                <p className="mt-1 text-[0.82rem] leading-5 text-muted">
                  {pastDue
                    ? 'This cancels the overdue subscription and stops future charges.'
                    : `Your plan stays active until ${formatDay(subscription.current_period_end)}. After that, full reports, exports and API keys stop working.`}
                </p>
              </div>
              <button type="button" onClick={() => setCancelOpen(false)} className="text-[0.78rem] font-medium text-muted">
                Close
              </button>
            </div>
            <label className="mt-4 block">
              <span className="text-[0.8125rem] font-semibold text-ink">Reason (optional)</span>
              <select
                value={cancelReason}
                onChange={(event) => setCancelReason(event.target.value)}
                className="mt-1.5 h-9 w-full rounded-sm border border-line bg-surface px-3 text-[0.8125rem] text-ink outline-none focus:border-brand-400"
              >
                {cancelReasons.map((reason) => (
                  <option key={reason} value={reason}>
                    {reason}
                  </option>
                ))}
              </select>
            </label>
            <div className="mt-5 flex flex-col-reverse gap-2 sm:flex-row sm:justify-end">
              <Button variant="secondary" size="sm" onClick={() => setCancelOpen(false)}>
                Keep plan
              </Button>
              <Button
                size="sm"
                disabled={cancel.isPending}
                onClick={() => cancel.mutate()}
                className="bg-red-600 hover:bg-red-700"
              >
                {cancel.isPending ? 'Scheduling…' : 'Cancel at period end'}
              </Button>
            </div>
          </div>
        </div>
      ) : null}
    </div>
  );
}

/** Where today sits in the current monthly billing period. */
function PeriodBar({ end, ending }: { end: string | null | undefined; ending: boolean }) {
  if (!end) return null;
  const endDate = new Date(end);
  const startDate = new Date(endDate);
  startDate.setMonth(startDate.getMonth() - 1);
  const total = endDate.getTime() - startDate.getTime();
  const elapsed = Math.min(Math.max(Date.now() - startDate.getTime(), 0), total);
  const left = Math.max(0, Math.ceil((endDate.getTime() - Date.now()) / 86_400_000));
  const pct = total > 0 ? (elapsed / total) * 100 : 0;
  return (
    <div className="mt-4">
      <div className="flex items-baseline justify-between text-[0.75rem] text-muted">
        <span>Current period</span>
        <span>
          <span className="font-medium text-ink">{left}</span> {left === 1 ? 'day' : 'days'} {ending ? 'of access left' : 'until renewal'}
        </span>
      </div>
      <div
        className="mt-1.5 h-1.5 overflow-hidden rounded-full bg-surface-soft"
        role="progressbar"
        aria-label="Billing period elapsed"
        aria-valuemin={0}
        aria-valuemax={100}
        aria-valuenow={Math.round(pct)}
      >
        <div
          className="h-full rounded-full"
          style={{ width: `${Math.max(2, pct)}%`, background: ending ? 'var(--severity-medium)' : 'var(--brand-500)' }}
        />
      </div>
    </div>
  );
}
