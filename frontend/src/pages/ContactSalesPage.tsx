import { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { CheckCircle, EnvelopeSimple, ShieldCheck } from '@phosphor-icons/react';
import { api } from '../lib/api';
import type { Plan } from '../lib/types';
import { Container } from '../components/ui/Container';
import { LeadCaptureForm } from '../components/LeadCaptureForm';

const fallbackPlans: Plan[] = [
  {
    slug: 'business',
    name: 'Business',
    description: 'Full reporting and API access for one team.',
    price: 'GH₵29',
    cadence: '/ month',
    features: [],
    badge: 'Recommended',
    cta_label: 'Choose Business',
    checkout_ready: false,
    featured: true,
  },
  {
    slug: 'enterprise',
    name: 'Enterprise',
    description: 'Custom assessment and audit workflows.',
    price: 'Custom',
    cadence: 'annual contract',
    features: [],
    badge: '',
    cta_label: 'Talk to sales',
    checkout_ready: false,
    featured: false,
  },
];

export function ContactSalesPage() {
  const [selectedPlan, setSelectedPlan] = useState('enterprise');
  const plansQuery = useQuery({
    queryKey: ['plans'],
    queryFn: api.plans,
    staleTime: 5 * 60_000,
    retry: false,
  });
  const plans = plansQuery.data?.plans?.filter((plan) => plan.slug !== 'standard') ?? [];

  return (
    <>
      <section className="border-b border-line bg-surface py-12 sm:py-16">
        <Container className="grid gap-9 lg:grid-cols-[0.85fr_1.15fr] lg:gap-16">
          <div>
            <span className="text-[0.68rem] font-bold tracking-[0.04em] text-brand-600 dark:text-brand-400">
              Contact sales
            </span>
            <h1 className="mt-3 max-w-lg font-display text-[2.2rem] font-bold leading-[1.08] tracking-[-0.04em] text-ink sm:text-[2.7rem]">
              Scope the right plan for your team.
            </h1>
            <p className="mt-4 max-w-lg text-[0.94rem] leading-7 text-muted">
              Tell us what you need to assess, how your team works, and whether you need custom
              limits or commercial terms. We will reply with the next step—no payment is collected
              through this form.
            </p>

            <div className="mt-7 space-y-4">
              {[
                ['Assess fit', 'We confirm your targets, authorization model and reporting needs.'],
                ['Agree scope', 'Choose Business or an Enterprise order form with custom limits.'],
                ['Start assessing', 'We set up access and help your team run the first assessment.'],
              ].map(([title, text], index) => (
                <div key={title} className="flex gap-3.5">
                  <span className="flex h-6 w-6 shrink-0 items-center justify-center rounded-full bg-brand-50 font-mono text-[0.62rem] font-bold text-brand-700 dark:bg-brand-500/10 dark:text-brand-300">
                    {String(index + 1).padStart(2, '0')}
                  </span>
                  <div>
                    <p className="text-[0.86rem] font-bold text-ink">{title}</p>
                    <p className="mt-0.5 text-[0.8rem] leading-6 text-muted">{text}</p>
                  </div>
                </div>
              ))}
            </div>

            <div className="mt-7 rounded border border-line bg-surface-soft/50 p-4">
              <p className="flex items-center gap-2 text-[0.76rem] font-bold text-ink">
                <EnvelopeSimple className="h-4 w-4 text-brand-500" />
                Prefer email?
              </p>
              <a
                href="mailto:security@vulncult.com?subject=Enterprise%20assessment"
                className="mt-1.5 inline-flex text-[0.78rem] font-semibold text-brand-600 hover:text-brand-700 dark:text-brand-400"
              >
                security@vulncult.com
              </a>
            </div>
          </div>

          <div className="rounded-lg border border-line bg-surface p-5 shadow-card sm:p-7">
            <div className="mb-5 flex items-start justify-between gap-4">
              <div>
                <h2 className="font-display text-[1.1rem] font-bold text-ink">Tell us about your scope</h2>
                <p className="mt-1 text-[0.74rem] text-muted">We usually reply within one business day.</p>
              </div>
              <ShieldCheck className="h-5 w-5 shrink-0 text-emerald-600" weight="bold" />
            </div>
            <LeadCaptureForm
              plans={plans.length ? plans : fallbackPlans}
              selectedPlan={selectedPlan}
              onPlanChange={setSelectedPlan}
              source="contact-sales"
              trackPath="/contact-sales"
            />
          </div>
        </Container>
      </section>

      <section className="py-12 sm:py-16">
        <Container>
          <div className="grid gap-6 md:grid-cols-3">
            {[
              ['Team access', 'Multiple operators can share reports, billing and scoped API keys.'],
              ['Custom limits', 'Higher API volume, additional targets and review workflows.'],
              ['Audit friendly', 'Deterministic findings, evidence digests and exportable reports.'],
            ].map(([title, text]) => (
              <div key={title} className="rounded-lg border border-line bg-surface p-5 shadow-soft">
                <CheckCircle className="h-5 w-5 text-brand-500" weight="bold" />
                <h3 className="mt-3 font-display text-[1rem] font-bold text-ink">{title}</h3>
                <p className="mt-1.5 text-[0.78rem] leading-6 text-muted">{text}</p>
              </div>
            ))}
          </div>
        </Container>
      </section>
    </>
  );
}
