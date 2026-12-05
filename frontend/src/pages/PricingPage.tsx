import { useEffect, useRef } from 'react';
import { Link } from 'react-router-dom';
import { api } from '../lib/api';
import { Container } from '../components/ui/Container';
import { PageHero } from '../components/ui/PageHero';
import { ButtonLink } from '../components/ui/Button';
import { IncludedMark } from '../components/graphics/PlanPreview';
import { PlanCard } from '../components/PlanCard';
import { FaqList } from '../components/FaqList';
import { usePlans } from '../lib/plans';


const comparison = [
  ['Checks per day', '1 limited check', 'Unlimited', 'Unlimited'],
  ['Assessment modules', 'Headers + cookies', 'All modules', 'All modules'],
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
      'MCP lets Claude Code call VulnCult’s assessment and report tools directly. The hosted MCP endpoint, the local MCP server and scoped API keys are included with Business. The same authorization and safe-scan rules apply.',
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

function Cell({ value }: { value: string }) {
  if (value === '—') {
    return (
      <span className="inline-flex items-center">
        <IncludedMark included={false} />
        <span className="sr-only">Not included</span>
      </span>
    );
  }
  if (value === 'Included') {
    return (
      <span className="inline-flex items-center gap-1.5">
        <IncludedMark included />
        Included
      </span>
    );
  }
  return <>{value}</>;
}

export function PricingPage() {
  const tracked = useRef(false);
  const { plans, business: businessPlan } = usePlans();

  useEffect(() => {
    if (tracked.current) return;
    tracked.current = true;
    api.track('pricing_view', '', '/pricing');
  }, []);


  return (
    <>
      <PageHero
        eyebrow="Pricing"
        title="Start with a free check. Upgrade when it matters."
        description="No per-seat pricing or surprise scan fees. The free plan shows what VulnCult looks for; Business gives you the full evidence and the tools to fix it."
      />

      <section className="border-b border-line bg-surface">
        <Container className="flex flex-wrap items-center justify-start gap-x-6 gap-y-2 py-3">
          {['Authorization required', 'Evidence retained', 'Bounded execution', 'Cancel any time'].map((label) => (
            <span key={label} className="inline-flex items-center gap-2 text-[0.74rem] font-medium text-muted">
              {label}
            </span>
          ))}
        </Container>
      </section>

      <section className="py-8 sm:py-10">
        <Container>
          <h2 className="sr-only">Plans</h2>
          <div className="grid gap-4 lg:grid-cols-3">
            {plans.map((plan) => (
              <PlanCard key={plan.slug} plan={plan} onSelect={() => api.track('cta_click', plan.name, '/pricing')} />
            ))}
          </div>
          <div className="mt-5 flex flex-col items-start justify-between gap-2 border border-line bg-surface px-4 py-3 sm:flex-row sm:items-center">
            <p className="text-[0.74rem] leading-5 text-muted">
              <span className="font-semibold text-ink">The free check is deliberately limited.</span>{' '}
              One check per day, two modules, preview findings. No card required.
            </p>
            <ButtonLink to="/#scanner" variant="ghost" size="sm" className="shrink-0">
              Try the free check
              
            </ButtonLink>
          </div>
          <p className="mt-2 text-[0.7rem] text-muted">
            Prices are in the currency shown at checkout. Taxes may be added based on your billing location.
          </p>
        </Container>
      </section>

      <section className="border-y border-line bg-surface-soft/40 py-8 sm:py-10">
        <Container>
          <div className="mb-4 max-w-2xl">
            <p className="text-[0.75rem] font-semibold text-muted">
              Compare
            </p>
            <h2 className="mt-2 text-[1.05rem] font-semibold tracking-normal text-ink">
              What changes when you upgrade.
            </h2>
          </div>
          <div className="overflow-x-auto border border-line bg-surface">
            <table className="w-full min-w-[680px] text-left">
              <thead className="border-b border-line bg-surface-soft/60 text-[0.68rem] font-semibold text-muted">
                <tr>
                  <th className="px-4 py-2">Feature</th>
                  <th className="px-4 py-2">Free</th>
                  <th className="px-4 py-2 text-ink">Business, {businessPlan?.price ?? '$29'}</th>
                  <th className="px-4 py-2">Enterprise</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-line">
                {comparison.map(([feature, free, business, enterprise]) => (
                  <tr key={feature}>
                    <td className="px-4 py-2 text-[0.76rem] font-medium text-ink">{feature}</td>
                    <td className="px-4 py-2 text-[0.74rem] text-muted"><Cell value={free} /></td>
                    <td className="bg-brand-50/40 px-4 py-2 text-[0.74rem] font-medium text-ink dark:bg-brand-500/[0.06]"><Cell value={business} /></td>
                    <td className="px-4 py-2 text-[0.74rem] text-muted"><Cell value={enterprise} /></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <p className="mt-2 text-[0.7rem] leading-5 text-muted">
            Full reports include every finding, evidence and remediation; previews intentionally
            expose only a small sample so you can judge coverage before paying.
          </p>
        </Container>
      </section>

      <section className="py-8 sm:py-10">
        <Container className="grid gap-8 lg:grid-cols-[0.8fr_1.2fr] lg:gap-12">
          <div>
            <p className="text-[0.75rem] font-semibold text-muted">
              FAQ
            </p>
            <h2 className="mt-2 text-[1.05rem] font-semibold tracking-normal text-ink">
              Straight answers.
            </h2>
            <p className="mt-2 max-w-md text-[0.875rem] leading-6 text-muted">
              If something is not clear, ask before you buy. We would rather scope it correctly
              than sell you a plan you do not need.
            </p>
            <ButtonLink to="/contact-sales" variant="secondary" size="sm" className="mt-4">
              Ask a question
              
            </ButtonLink>
          </div>
          <FaqList items={faqs} />
        </Container>
      </section>

      <section className="border-t border-line bg-surface py-6 sm:py-8">
        <Container className="flex flex-col items-start justify-between gap-3 sm:flex-row sm:items-center">
          <div>
            <p className="text-[0.9rem] font-semibold tracking-normal text-ink">Need custom limits or an audit trail?</p>
            <p className="mt-1 text-[0.78rem] text-muted">Talk to us about Enterprise. No checkout needed.</p>
          </div>
          <div className="flex gap-2">
            <ButtonLink to="/contact-sales" variant="secondary" size="sm">
              Contact sales
            </ButtonLink>
            <Link to="/#scanner" className="inline-flex items-center gap-1 px-2 text-[0.74rem] font-semibold text-brand-600 dark:text-brand-400">
              Start free
              
            </Link>
          </div>
        </Container>
      </section>
    </>
  );
}
