import { useState } from 'react';
import { useMutation, useQuery } from '@tanstack/react-query';
import { Link, Navigate, useParams } from 'react-router-dom';
import { api } from '../../lib/api';
import { Button, ButtonLink } from '../../components/ui/Button';
import { Container } from '../../components/ui/Container';
import { Spinner } from '../../components/ui/Spinner';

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

function CheckoutLoading() {
  return (
    <section className="py-16">
      <div className="flex justify-center" role="status" aria-label="Loading checkout">
        <Spinner />
      </div>
    </section>
  );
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
  if (session.isLoading) return <CheckoutLoading />;
  if (!authenticated) {
    return <Navigate to={`/account?next=${encodeURIComponent(`/checkout/${plan}`)}`} replace />;
  }
  if (accountQuery.isLoading) return <CheckoutLoading />;
  if (accountQuery.isError || !accountQuery.data) {
    return (
      <section className="py-12">
        <Container>
          <div className="mx-auto max-w-md rounded-sm border border-red-200 bg-red-50 p-6 text-[0.82rem] font-medium text-red-700 dark:border-red-500/25 dark:bg-red-500/10 dark:text-red-300">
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
  const price = checkout.price || 'GH₵29';

  return (
    <section className="py-10 sm:py-14">
      <Container>
        <div className="mx-auto grid max-w-3xl gap-5 lg:grid-cols-[minmax(0,1fr)_280px] lg:items-start">
          <div className="rounded-sm border border-line bg-surface p-6">
            <h1 className="text-[1.2rem] font-semibold tracking-normal text-ink">Activate Business</h1>
            <p className="mt-1.5 text-[0.85rem] leading-5 text-muted">
              Full reports, every assessment profile and API access for {account.user.email}.
            </p>

            {available ? (
              <div className="mt-5 border-t border-line pt-5">
                <h2 className="text-[0.95rem] font-semibold text-ink">Payment method</h2>
                <p className="mt-1 text-[0.8rem] leading-5 text-muted">
                  You will continue to Paystack’s hosted checkout. VulnCult never receives or stores your card details.
                </p>
                <p className="mt-3 text-[0.85rem] text-ink">Paystack — cards and supported local payment methods.</p>

                <label className="mt-4 flex items-start gap-2.5 rounded-sm border border-line bg-surface-soft/40 p-3 text-[0.78rem] leading-5 text-muted">
                  <input
                    type="checkbox"
                    checked={consent}
                    onChange={(event) => setConsent(event.target.checked)}
                    className="mt-0.5 h-4 w-4 rounded-sm border-line text-brand-500 focus:ring-brand-500"
                  />
                  <span>
                    I authorize VulnCult to charge {price} {checkout.currency || 'GHS'} now and monthly until I cancel.
                    I can cancel from Billing at any time; access continues through the paid period.
                  </span>
                </label>

                {error ? (
                  <p
                    role="alert"
                    className="mt-3 rounded-sm border border-red-200 bg-red-50 px-3 py-2 text-[0.8rem] font-medium text-red-700 dark:border-red-500/25 dark:bg-red-500/10 dark:text-red-300"
                  >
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
                  {start.isPending ? 'Opening Paystack…' : `Continue to Paystack · ${price}`}
                </Button>
                <p className="mt-2.5 text-center text-[0.75rem] text-muted">
                  Encrypted checkout. Cancel any time before the next renewal.
                </p>
              </div>
            ) : (
              <div className="mt-5 border-t border-line pt-5">
                <div className="rounded-sm border border-amber-200 bg-amber-50 p-4 dark:border-amber-500/25 dark:bg-amber-500/10">
                  <p className="text-[0.85rem] font-semibold text-amber-900 dark:text-amber-200">{copy.title}</p>
                  <p className="mt-1.5 text-[0.78rem] leading-5 text-amber-800 dark:text-amber-300">{copy.body}</p>
                </div>
                <div className="mt-4 flex flex-col gap-2 sm:flex-row">
                  {checkout.reason === 'already_subscribed' || checkout.reason === 'past_due' ? (
                    <ButtonLink to="/account/billing" size="sm">
                      Go to billing
                    </ButtonLink>
                  ) : (
                    <ButtonLink to="/contact-sales" size="sm">
                      Contact sales
                    </ButtonLink>
                  )}
                  <ButtonLink to="/pricing" variant="secondary" size="sm">
                    Compare plans
                  </ButtonLink>
                </div>
              </div>
            )}

            <p className="mt-4 text-[0.75rem] leading-5 text-muted">
              By continuing you agree to the{' '}
              <Link to="/legal/terms" className="font-medium text-brand-600 hover:text-brand-700 dark:text-brand-400">
                Terms
              </Link>{' '}
              and{' '}
              <Link to="/legal/refund" className="font-medium text-brand-600 hover:text-brand-700 dark:text-brand-400">
                Refund Policy
              </Link>
              .
            </p>
            <Link to="/pricing" className="mt-3 inline-block text-[0.8rem] font-medium text-muted hover:text-ink">
              Back to pricing
            </Link>
          </div>

          <aside className="rounded-sm border border-line bg-surface p-5">
            <h2 className="text-[0.95rem] font-semibold text-ink">Order summary</h2>
            <div className="mt-3 flex items-start justify-between gap-3 border-b border-line pb-3">
              <div>
                <p className="text-[0.85rem] font-semibold text-ink">Business</p>
                <p className="mt-0.5 text-[0.75rem] text-muted">Monthly subscription</p>
              </div>
              <p className="text-[0.9rem] font-semibold text-ink">{price}</p>
            </div>
            <ul className="mt-3 space-y-1.5">
              {businessFeatures.map((feature) => (
                <li key={feature} className="text-[0.78rem] leading-5 text-muted">
                  {feature}
                </li>
              ))}
            </ul>
            <div className="mt-4 flex items-end justify-between gap-3 border-t border-line pt-3">
              <div>
                <p className="text-[0.75rem] font-medium text-muted">Due today</p>
                <p className="mt-0.5 text-[0.7rem] text-muted">Then monthly until canceled</p>
              </div>
              <p className="text-[1.2rem] font-semibold text-ink">{price}</p>
            </div>
            <p className="mt-4 text-[0.75rem] leading-5 text-muted">
              No setup fee. Cancel from Billing before renewal. Access stays active through the current period.
            </p>
          </aside>
        </div>
      </Container>
    </section>
  );
}
