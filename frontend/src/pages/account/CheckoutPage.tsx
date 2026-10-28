import { useState } from 'react';
import { useMutation, useQuery } from '@tanstack/react-query';
import { Link, Navigate, useParams } from 'react-router-dom';
import {
  ArrowLeft,
  ArrowRight,
  CheckCircle,
  CreditCard,
  Lock,
  ShieldCheck,
  WarningCircle,
} from '@phosphor-icons/react';
import { api } from '../../lib/api';
import { Button, ButtonLink } from '../../components/ui/Button';
import { Container } from '../../components/ui/Container';

const businessFeatures = [
  'Unlimited full assessments',
  'All 27 modules and assessment profiles',
  'Full findings, evidence and remediation',
  'PDF and JSON exports',
  '10,000 API requests per month',
  'Local MCP server for Claude Code',
];

function unavailableCopy(reason: string) {
  if (reason === 'already_subscribed') {
    return {
      title: 'You already have an active plan',
      body: 'Manage the renewal, payment details or cancellation from your billing page.',
    };
  }
  if (reason === 'past_due') {
    return {
      title: 'Your last payment failed',
      body: 'Update your payment details to resolve the outstanding balance and restore Business access.',
    };
  }
  if (reason === 'payments_not_configured' || reason === 'plan_not_configured') {
    return {
      title: 'Online checkout is not enabled on this deployment',
      body: 'Your account is ready, but this server has no connected payment provider. Contact us to activate Business manually.',
    };
  }
  return {
    title: 'Checkout is temporarily unavailable',
    body: 'We could not load the billing configuration for this plan. Try again shortly or contact support.',
  };
}

export function CheckoutPage() {
  const { plan = '' } = useParams();
  const [consent, setConsent] = useState(false);
  const [error, setError] = useState('');
  const session = useQuery({
    queryKey: ['auth-session'],
    queryFn: api.authSession,
    retry: false,
    staleTime: 0,
  });
  const authenticated = Boolean(session.data?.authenticated);
  const accountQuery = useQuery({
    queryKey: ['account'],
    queryFn: api.account,
    enabled: authenticated,
    retry: false,
  });
  const start = useMutation({
    mutationFn: () => api.checkout('business', '/account/billing'),
    onSuccess: (data) => window.location.assign(data.url),
    onError: (err) => {
      const message = err instanceof Error ? err.message : 'Could not start checkout.';
      setError(
        message.toLowerCase().includes('not enabled') || message.toLowerCase().includes('not available')
          ? 'Online checkout is not enabled on this server. Contact support to activate Business.'
          : message,
      );
    },
  });

  if (plan === 'enterprise') return <Navigate to="/contact-sales" replace />;
  if (plan !== 'business') return <Navigate to="/pricing" replace />;
  if (session.isLoading) {
    return (
      <section className="border-t border-line bg-surface-soft/30 py-9 sm:py-12">
        <Container>
          <div className="mx-auto h-96 max-w-[1020px] animate-pulse rounded-lg border border-line bg-surface" />
        </Container>
      </section>
    );
  }
  if (!authenticated) {
    return (
      <Navigate
        to={`/account?next=${encodeURIComponent(`/checkout/${plan}`)}`}
        replace
      />
    );
  }
  if (accountQuery.isLoading) {
    return (
      <section className="border-t border-line bg-surface-soft/30 py-9 sm:py-12">
        <Container>
          <div className="mx-auto h-96 max-w-[1020px] animate-pulse rounded-lg border border-line bg-surface" />
        </Container>
      </section>
    );
  }
  if (accountQuery.isError || !accountQuery.data) {
    return (
      <section className="border-t border-line bg-surface-soft/30 py-9 sm:py-12">
        <Container>
          <div className="mx-auto max-w-xl rounded-lg border border-red-200 bg-red-50 p-6 text-sm font-medium text-red-700 dark:border-red-500/25 dark:bg-red-500/10 dark:text-red-300">
            Could not load your account. Refresh the page or sign in again.
          </div>
        </Container>
      </section>
    );
  }

  const account = accountQuery.data;
  const checkout = account.checkout;
  const available = checkout.available;
  const copy = unavailableCopy(checkout.reason);

  return (
    <section className="border-t border-line bg-surface-soft/30 py-9 sm:py-12">
      <Container>
        <Link
          to="/pricing"
          className="inline-flex items-center gap-1.5 text-[0.74rem] font-bold text-muted transition hover:text-ink"
        >
          <ArrowLeft className="h-3.5 w-3.5" />
          Back to pricing
        </Link>

        <div className="mx-auto mt-5 grid max-w-[1020px] gap-6 lg:grid-cols-[minmax(0,1fr)_360px] lg:items-start">
          <div>
            <div className="rounded-lg border border-line bg-surface p-5 shadow-soft sm:p-7">
              <p className="text-[0.64rem] font-bold tracking-[0.04em] text-brand-600 dark:text-brand-400">
                Secure checkout
              </p>
              <h1 className="mt-1.5 font-display text-[1.9rem] font-bold tracking-[-0.04em] text-ink">
                Activate Business
              </h1>
              <p className="mt-2 max-w-xl text-[0.84rem] leading-6 text-muted">
                Full reports, every assessment profile and API access for {account.user.email}.
              </p>

              <div className="mt-6 grid gap-2.5 sm:grid-cols-3">
                {[
                  ['1', 'Account', 'Signed in'],
                  ['2', 'Payment', 'Paystack'],
                  ['3', 'Access', 'Instant'],
                ].map(([step, title, detail], index) => (
                  <div
                    key={step}
                    className={
                      index === 0
                        ? 'rounded border border-brand-200 bg-brand-50/70 p-3 dark:border-brand-500/30 dark:bg-brand-500/[0.08]'
                        : 'rounded border border-line bg-surface-soft/40 p-3'
                    }
                  >
                    <span className="flex h-5 w-5 items-center justify-center rounded-full bg-ink text-[0.62rem] font-bold text-white">
                      {index === 0 ? <CheckCircle className="h-3.5 w-3.5" weight="fill" /> : step}
                    </span>
                    <p className="mt-2 text-[0.74rem] font-bold text-ink">{title}</p>
                    <p className="mt-0.5 text-[0.66rem] text-muted">{detail}</p>
                  </div>
                ))}
              </div>

              {available ? (
                <div className="mt-6 border-t border-line pt-5">
                  <h2 className="font-display text-[1.05rem] font-bold text-ink">Payment method</h2>
                  <p className="mt-1 text-[0.76rem] leading-5 text-muted">
                    You will continue to Paystack’s hosted checkout. VulnCult never receives or
                    stores your card details.
                  </p>
                  <div className="mt-4 flex items-center gap-3 rounded border border-line bg-surface-soft/40 p-3.5">
                    <span className="flex h-9 w-9 items-center justify-center rounded bg-white text-brand-600 shadow-soft dark:bg-white/10 dark:text-brand-300">
                      <CreditCard className="h-4 w-4" />
                    </span>
                    <div>
                      <p className="text-[0.78rem] font-bold text-ink">Paystack</p>
                      <p className="mt-0.5 text-[0.68rem] text-muted">Cards and supported local payment methods.</p>
                    </div>
                  </div>

                  <label className="mt-5 flex items-start gap-2.5 rounded border border-line bg-surface-soft/40 p-3.5 text-[0.72rem] leading-5 text-muted">
                    <input
                      type="checkbox"
                      checked={consent}
                      onChange={(event) => setConsent(event.target.checked)}
                      className="mt-0.5 h-4 w-4 rounded border-line text-brand-500 focus:ring-brand-500"
                    />
                    <span>
                      I authorize VulnCult to charge {checkout.price || 'GH₵29'} {checkout.currency || 'GHS'} now and
                      monthly until I cancel. I can cancel from Billing at any time; access continues
                      through the paid period.
                    </span>
                  </label>

                  {error ? (
                    <p role="alert" className="mt-3 flex items-start gap-2 rounded border border-red-200 bg-red-50 px-3 py-2 text-[0.74rem] font-medium text-red-700 dark:border-red-500/25 dark:bg-red-500/10 dark:text-red-300">
                      <WarningCircle className="mt-0.5 h-3.5 w-3.5 shrink-0" weight="fill" />
                      {error}
                    </p>
                  ) : null}

                  <Button
                    size="md"
                    className="mt-4 w-full"
                    disabled={!consent || start.isPending}
                    onClick={() => {
                      setError('');
                      start.mutate();
                    }}
                  >
                    {start.isPending ? 'Opening Paystack…' : `Continue to Paystack · ${checkout.price || 'GH₵29'}`}
                    <ArrowRight className="h-4 w-4" />
                  </Button>
                  <p className="mt-2.5 flex items-center justify-center gap-1.5 text-[0.66rem] text-muted">
                    <Lock className="h-3 w-3" />
                    Encrypted checkout. Cancel any time before the next renewal.
                  </p>
                </div>
              ) : (
                <div className="mt-6 border-t border-line pt-5">
                  <div className="rounded border border-amber-200 bg-amber-50 p-4 dark:border-amber-500/25 dark:bg-amber-500/10">
                    <p className="flex items-start gap-2 text-[0.8rem] font-bold text-amber-900 dark:text-amber-200">
                      <WarningCircle className="mt-0.5 h-4 w-4 shrink-0" weight="fill" />
                      {copy.title}
                    </p>
                    <p className="mt-1.5 text-[0.74rem] leading-5 text-amber-800 dark:text-amber-300">
                      {copy.body}
                    </p>
                  </div>
                  <div className="mt-4 flex flex-col gap-2 sm:flex-row">
                    {checkout.reason === 'already_subscribed' || checkout.reason === 'past_due' ? (
                      <ButtonLink to="/account/billing" size="sm">
                        Go to billing
                        <ArrowRight className="h-3.5 w-3.5" />
                      </ButtonLink>
                    ) : (
                      <ButtonLink to="/contact-sales" size="sm">
                        Contact sales
                        <ArrowRight className="h-3.5 w-3.5" />
                      </ButtonLink>
                    )}
                    <ButtonLink to="/pricing" variant="secondary" size="sm">
                      Compare plans
                    </ButtonLink>
                  </div>
                </div>
              )}
            </div>

            <p className="mt-4 flex items-center justify-center gap-1.5 text-center text-[0.68rem] text-muted">
              <ShieldCheck className="h-3.5 w-3.5 text-emerald-600" />
              By continuing you agree to the{' '}
              <Link to="/legal/terms" className="font-semibold text-brand-600 hover:text-brand-700 dark:text-brand-400">
                Terms
              </Link>{' '}
              and{' '}
              <Link to="/legal/refund" className="font-semibold text-brand-600 hover:text-brand-700 dark:text-brand-400">
                Refund Policy
              </Link>
              .
            </p>
          </div>

          <aside className="rounded-lg border border-line bg-surface p-5 shadow-soft lg:sticky lg:top-24">
            <h2 className="font-display text-[1rem] font-bold text-ink">Order summary</h2>
            <div className="mt-3 flex items-start justify-between gap-3 border-b border-line pb-3">
              <div>
                <p className="text-[0.82rem] font-bold text-ink">Business</p>
                <p className="mt-0.5 text-[0.68rem] text-muted">Monthly subscription</p>
              </div>
              <p className="text-[0.88rem] font-bold text-ink">{checkout.price || 'GH₵29'}</p>
            </div>
            <ul className="mt-3 space-y-2.5">
              {businessFeatures.map((feature) => (
                <li key={feature} className="flex items-start gap-2 text-[0.73rem] leading-5 text-muted">
                  <CheckCircle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-emerald-600" weight="fill" />
                  {feature}
                </li>
              ))}
            </ul>
            <div className="mt-4 flex items-end justify-between gap-3 border-t border-line pt-3">
              <div>
                <p className="text-[0.72rem] font-semibold text-muted">Due today</p>
                <p className="mt-0.5 text-[0.62rem] text-muted">Then monthly until canceled</p>
              </div>
              <p className="font-display text-[1.4rem] font-bold tracking-tight text-ink">
                {checkout.price || 'GH₵29'}
              </p>
            </div>
            <div className="mt-4 rounded border border-line bg-surface-soft/50 p-3">
              <p className="text-[0.68rem] font-bold text-ink">No setup fee</p>
              <p className="mt-0.5 text-[0.66rem] leading-5 text-muted">
                Cancel from Billing before renewal. Access stays active through the current period.
              </p>
            </div>
          </aside>
        </div>
      </Container>
    </section>
  );
}
