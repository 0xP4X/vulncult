import { useEffect, useRef } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Link } from 'react-router-dom';
import {
  ArrowRight,
  Check,
  CaretDown,
  Clock,
  Lock,
  ShieldCheck,
  Timer,
} from '@phosphor-icons/react';
import { api } from '../lib/api';
import type { Plan } from '../lib/types';
import { cn } from '../lib/utils';
import { Container } from '../components/ui/Container';
import { PageHero } from '../components/ui/PageHero';
import { ButtonLink } from '../components/ui/Button';

const fallbackPlans: Plan[] = [
  {
    slug: 'standard',
    name: 'Free',
    description: 'Check the basics before you commit.',
    price: '$0',
    cadence: 'forever',
    features: [
      '1 limited check every 24 hours',
      'Headers and cookies modules',
      '1 finding and 3 check results in the preview',
      'No exports or API access',
    ],
    badge: '',
    cta_label: 'Start a free check',
    checkout_ready: false,
    featured: false,
  },
  {
    slug: 'business',
    name: 'Business',
    description: 'Full assessments for teams shipping production software.',
    price: 'GH₵29',
    cadence: '/ month',
    features: [
      'Full assessments without daily limits',
      'All 9 modules and assessment profiles',
      'Full findings, evidence and remediation',
      'PDF and JSON report exports',
      '10,000 API requests per month',
      'MCP server for Claude Code',
      'Email support',
    ],
    badge: 'Recommended',
    cta_label: 'Choose Business',
    checkout_ready: false,
    featured: true,
  },
  {
    slug: 'enterprise',
    name: 'Enterprise',
    description: 'Custom limits, workflows and commercial terms.',
    price: 'Custom',
    cadence: 'annual contract',
    features: [
      'Everything in Business',
      'Custom API limits and target scope',
      'Access review and onboarding',
      'Priority support',
      'Order form and invoicing',
    ],
    badge: '',
    cta_label: 'Talk to sales',
    checkout_ready: false,
    featured: false,
  },
];

const comparison = [
  ['Checks per day', '1 limited check', 'Unlimited', 'Unlimited'],
  ['Assessment modules', 'Headers + cookies', 'All 9', 'All 9'],
  ['Report findings', '1 visible finding', 'Full set', 'Full set'],
  ['Evidence and remediation', 'Preview only', 'Included', 'Included'],
  ['PDF and JSON exports', '—', 'Included', 'Included'],
  ['Saved report history', 'Preview', 'Full', 'Full'],
  ['API requests / month', '—', '10,000', 'Custom'],
  ['MCP server', '—', 'Included', 'Included'],
  ['Support', 'Community', 'Email', 'Priority'],
];

const faqs = [
  {
    question: 'What exactly does the free plan include?',
    answer:
      'Free includes one limited check every 24 hours, restricted to the headers and cookies modules. The saved report shows a preview of one finding and three check results. Exports, full evidence and API access require Business.',
  },
  {
    question: 'Can I cancel Business at any time?',
    answer:
      'Yes. Cancel from Account → Billing. Your Business access continues through the end of the paid month, then the account returns to the free preview. There is no separate cancellation fee.',
  },
  {
    question: 'What is MCP, and is it included?',
    answer:
      'MCP lets Claude Code call VulnCult’s assessment and report tools directly. The local MCP server and scoped API keys are included with Business. The same authorization and safe-scan rules apply.',
  },
  {
    question: 'Do you charge per target or per scan?',
    answer:
      'No. Business is a flat monthly fee for full assessments and 10,000 API requests. Enterprise can set custom API limits and target scope by order form.',
  },
  {
    question: 'Which payment methods are supported?',
    answer:
      'Business checkout runs through Paystack when online payments are enabled for the deployment. Paystack supports cards and local payment methods. Enterprise is invoiced by agreement.',
  },
  {
    question: 'Does a clean report prove my application is secure?',
    answer:
      'No. VulnCult checks externally observable configuration and exposure. It does not replace code review, authenticated testing or manual penetration testing.',
  },
];

export function PricingPage() {
  const tracked = useRef(false);
  const plansQuery = useQuery({
    queryKey: ['plans'],
    queryFn: api.plans,
    staleTime: 5 * 60_000,
    retry: false,
  });
  const plans = plansQuery.data?.plans?.length ? plansQuery.data.plans : fallbackPlans;
  const businessPlan = plans.find((plan) => plan.slug === 'business');

  useEffect(() => {
    if (tracked.current) return;
    tracked.current = true;
    api.track('pricing_view', '', '/pricing');
  }, []);

  function planPath(plan: Plan) {
    if (plan.slug === 'business') return '/checkout/business';
    if (plan.slug === 'enterprise') return '/contact-sales';
    return '/#scanner';
  }

  return (
    <>
      <PageHero
        eyebrow="Pricing"
        title="Start with a free check. Upgrade when it matters."
        description="No per-seat pricing or surprise scan fees. The free plan shows what VulnCult looks for; Business gives you the full evidence and the tools to fix it."
      />

      <section className="border-b border-line bg-surface">
        <Container className="flex flex-wrap items-center justify-center gap-x-8 gap-y-3 py-4">
          {[
            { icon: ShieldCheck, label: 'Authorization required' },
            { icon: Lock, label: 'Evidence retained' },
            { icon: Timer, label: 'Bounded execution' },
            { icon: Clock, label: 'Cancel any time' },
          ].map(({ icon: Icon, label }) => (
            <span key={label} className="inline-flex items-center gap-2 text-[0.76rem] font-semibold text-muted">
              <Icon className="h-4 w-4 text-brand-500" />
              {label}
            </span>
          ))}
        </Container>
      </section>

      <section className="py-12 sm:py-16">
        <Container>
          <div className="grid gap-5 lg:grid-cols-3">
            {plans.map((plan) => {
              const isBusiness = plan.slug === 'business';
              return (
                <article
                  key={plan.slug}
                  className={cn(
                    'relative flex flex-col rounded-lg border p-6 shadow-soft sm:p-7',
                    plan.featured
                      ? 'border-navy-700 bg-navy-900 text-white shadow-card'
                      : 'border-line bg-surface',
                  )}
                >
                  {plan.badge ? (
                    <span className="absolute -top-3 left-6 rounded bg-brand-500 px-3 py-1 text-[0.62rem] font-bold tracking-[0.04em] text-white shadow-soft">
                      {plan.badge}
                    </span>
                  ) : null}
                  <div className="flex items-start justify-between gap-3">
                    <div>
                      <h2 className={cn('font-display text-lg font-bold tracking-tight', plan.featured ? 'text-white' : 'text-ink')}>
                        {plan.name}
                      </h2>
                      <p className={cn('mt-1.5 min-h-[44px] text-[0.82rem] leading-6', plan.featured ? 'text-slate-400' : 'text-muted')}>
                        {plan.description}
                      </p>
                    </div>
                    {isBusiness ? (
                      <span className="shrink-0 rounded bg-white/10 px-2 py-1 text-[0.6rem] font-bold tracking-[0.04em] text-brand-300">
                        Best value
                      </span>
                    ) : null}
                  </div>
                  <div className="mt-5 flex items-end gap-1.5">
                    <span className={cn('font-display text-[2.6rem] font-bold leading-none tracking-tight', plan.featured ? 'text-white' : 'text-ink')}>
                      {plan.price}
                    </span>
                    <span className={cn('pb-1 text-[0.78rem] font-semibold', plan.featured ? 'text-slate-400' : 'text-muted')}>
                      {plan.cadence}
                    </span>
                  </div>
                  <ul className={cn('mt-6 flex-1 space-y-2.5 border-t pt-6 text-[0.82rem]', plan.featured ? 'border-white/10' : 'border-line')}>
                    {plan.features.map((feature) => (
                      <li key={feature} className={cn('flex items-start gap-2', plan.featured ? 'text-slate-300' : 'text-muted')}>
                        <Check className={cn('mt-0.5 h-4 w-4 shrink-0', plan.featured ? 'text-brand-400' : 'text-emerald-500')} />
                        {feature}
                      </li>
                    ))}
                  </ul>
                  <ButtonLink
                    to={planPath(plan)}
                    variant={plan.featured ? 'primary' : 'secondary'}
                    className="mt-7 w-full"
                    onClick={() => api.track('cta_click', plan.name, '/pricing')}
                  >
                    {plan.cta_label}
                    <ArrowRight className="h-4 w-4" />
                  </ButtonLink>
                </article>
              );
            })}
          </div>
          <div className="mt-6 flex flex-col items-center justify-between gap-3 rounded-lg border border-line bg-surface px-4 py-3.5 text-center shadow-soft sm:flex-row sm:text-left">
            <p className="text-[0.76rem] leading-5 text-muted">
              <span className="font-bold text-ink">The free check is deliberately limited.</span>{' '}
              One check per day, two modules, preview findings. No card required.
            </p>
            <ButtonLink to="/#scanner" variant="ghost" size="sm" className="shrink-0">
              Try the free check
              <ArrowRight className="h-3.5 w-3.5" />
            </ButtonLink>
          </div>
          <p className="mt-3 text-center text-[0.7rem] text-muted">
            Prices are in the currency shown at checkout. Taxes may be added based on your billing location.
          </p>
        </Container>
      </section>

      <section className="border-y border-line bg-surface-soft/40 py-12 sm:py-16">
        <Container>
          <div className="mb-6 max-w-2xl">
            <span className="text-[0.68rem] font-bold tracking-[0.04em] text-brand-600 dark:text-brand-400">
              Compare
            </span>
            <h2 className="mt-2 font-display text-[1.8rem] font-bold tracking-[-0.03em] text-ink">
              What changes when you upgrade.
            </h2>
          </div>
          <div className="overflow-x-auto rounded-lg border border-line bg-surface shadow-soft">
            <table className="w-full min-w-[680px] text-left">
              <thead className="border-b border-line bg-surface-soft/60 text-[0.64rem] font-bold tracking-[0.04em] text-muted">
                <tr>
                  <th className="px-5 py-3.5">Feature</th>
                  <th className="px-4 py-3.5">Free</th>
                  <th className="px-4 py-3.5 text-brand-700 dark:text-brand-300">Business · {businessPlan?.price ?? 'GH₵29'}</th>
                  <th className="px-5 py-3.5">Enterprise</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-line">
                {comparison.map(([feature, free, business, enterprise]) => (
                  <tr key={feature}>
                    <td className="px-5 py-3 text-[0.78rem] font-semibold text-ink">{feature}</td>
                    <td className="px-4 py-3 text-[0.74rem] text-muted">{free}</td>
                    <td className="bg-brand-50/40 px-4 py-3 text-[0.74rem] font-semibold text-ink dark:bg-brand-500/[0.06]">{business}</td>
                    <td className="px-5 py-3 text-[0.74rem] text-muted">{enterprise}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <p className="mt-3 text-[0.7rem] leading-5 text-muted">
            Full reports include every finding, evidence and remediation; previews intentionally
            expose only a small sample so you can judge coverage before paying.
          </p>
        </Container>
      </section>

      <section className="py-12 sm:py-16">
        <Container className="grid gap-10 lg:grid-cols-[0.8fr_1.2fr] lg:gap-16">
          <div>
            <span className="text-[0.68rem] font-bold tracking-[0.04em] text-brand-600 dark:text-brand-400">
              FAQ
            </span>
            <h2 className="mt-2 font-display text-[1.8rem] font-bold tracking-[-0.03em] text-ink">
              Straight answers.
            </h2>
            <p className="mt-3 max-w-md text-[0.88rem] leading-7 text-muted">
              If something is not clear, ask before you buy. We would rather scope it correctly
              than sell you a plan you do not need.
            </p>
            <ButtonLink to="/contact-sales" variant="secondary" size="sm" className="mt-5">
              Ask a question
              <ArrowRight className="h-3.5 w-3.5" />
            </ButtonLink>
          </div>
          <div className="space-y-3">
            {faqs.map((faq) => (
              <details key={faq.question} className="group rounded border border-line bg-surface px-5 py-1 shadow-soft">
                <summary className="flex cursor-pointer list-none items-center justify-between gap-4 py-4 text-[0.86rem] font-semibold text-ink [&::-webkit-details-marker]:hidden">
                  {faq.question}
                  <CaretDown className="h-4 w-4 shrink-0 text-muted transition group-open:rotate-180" />
                </summary>
                <p className="pb-4 text-[0.82rem] leading-6 text-muted">{faq.answer}</p>
              </details>
            ))}
          </div>
        </Container>
      </section>

      <section className="border-t border-line bg-surface py-10 sm:py-12">
        <Container className="flex flex-col items-start justify-between gap-4 sm:flex-row sm:items-center">
          <div>
            <p className="font-display text-[1.3rem] font-bold tracking-tight text-ink">Need custom limits or an audit trail?</p>
            <p className="mt-1 text-[0.78rem] text-muted">Talk to us about Enterprise. No checkout needed.</p>
          </div>
          <div className="flex gap-2">
            <ButtonLink to="/contact-sales" variant="secondary" size="sm">
              Contact sales
            </ButtonLink>
            <Link to="/#scanner" className="inline-flex items-center gap-1.5 px-2 text-[0.76rem] font-bold text-brand-600 dark:text-brand-400">
              Start free
              <ArrowRight className="h-3.5 w-3.5" />
            </Link>
          </div>
        </Container>
      </section>
    </>
  );
}
