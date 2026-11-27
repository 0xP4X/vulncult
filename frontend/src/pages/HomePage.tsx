import { useEffect, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useNavigate } from 'react-router-dom';
import { api } from '../lib/api';
import type { Plan, ScanProfile, VerifyPayload } from '../lib/types';
import { cn } from '../lib/utils';
import { Container } from '../components/ui/Container';
import { SectionHeading } from '../components/ui/SectionHeading';
import { ButtonAnchor, ButtonLink } from '../components/ui/Button';
import { SecurityRadar } from '../components/ui/SecurityRadar';
import { ScanForm } from '../components/ScanForm';
import { saveRunLocally } from '../lib/history';
import { ScanProgressScreen } from '../components/ui/ScanProgressScreen';

const featuredModuleIds = ['headers', 'tls', 'exposure'];

const proofPoints = [
  {
    title: 'Scope enforced',
    text: 'Authorization checks run before every request.',
  },
  {
    title: 'Evidence documented',
    text: 'Each finding includes observation, confidence, and limits.',
  },
  {
    title: 'Bounded execution',
    text: 'Strict time limits and fixed assessment scope.',
  },
  {
    title: 'Non-destructive',
    text: 'No exploit payloads, writes, or target changes.',
  },
];

const homeFaqs = [
  {
    question: 'What does a VulnCult assessment check?',
    answer:
      'Nine modules: headers, cookies, CORS, HTTP methods, server disclosure, directory listing, TLS, sensitive files, PHP runtime. All non-destructive, authorized targets only.',
  },
  {
    question: 'Is the free check really free?',
    answer:
      'Yes. One limited check every 24 hours on headers and cookies — no card, no trial. Full evidence and exports require Business.',
  },
  {
    question: 'Do I need to install anything?',
    answer:
      'No. VulnCult runs from its own infrastructure. Point it at an authorized target and read the report in the browser.',
  },
  {
    question: 'How is this different from an alert feed?',
    answer:
      'Advisories tell you a CVE exists. An assessment tells you if it exists on your target, with evidence you can verify.',
  },
  {
    question: 'Can my team or AI tools use the results?',
    answer:
      'Yes. PDF/JSON exports on Business. MCP server lets Claude Code pull deterministic briefs from the same evidence.',
  },
  {
    question: 'What are the limits of a clean report?',
    answer:
      'A clean report means the checked conditions were not observed. It is not code review, authenticated testing, or a pentest — and does not guarantee absence of vulnerabilities.',
  },
];

// Mirrors the live /api/plans payload verbatim so the homepage strip never
// drifts from the pricing page when the API is briefly unreachable.
function fallbackPlans(): Plan[] {
  return [
    {
      slug: 'standard',
      name: 'Free',
      description: 'A limited daily check for a single external target.',
      price: '$0',
      cadence: 'forever',
      features: [
        '1 limited check every 24 hours',
        '2 core modules: headers and cookies',
        'Preview of 1 finding',
        'No evidence, exports or API access',
      ],
      badge: '',
      cta_label: 'Start free check',
      checkout_ready: false,
      api_access: false,
      full_report: false,
      featured: false,
    },
    {
      slug: 'business',
      name: 'Business',
      description: 'Full assessments and API access for production teams.',
      price: 'GH₵29',
      cadence: '/ month',
      features: [
        'Full assessments without daily limits',
        'All 27 modules and every profile',
        'Full findings, evidence and remediation',
        'PDF and JSON report exports',
        '10,000 API requests per month',
        'Email support',
      ],
      badge: 'Most popular',
      cta_label: 'Choose Business',
      checkout_ready: true,
      api_access: true,
      full_report: true,
      featured: true,
    },
    {
      slug: 'enterprise',
      name: 'Enterprise',
      description: 'Custom limits and commercial terms for larger security teams.',
      price: 'Custom',
      cadence: 'annual contract',
      features: [
        'Custom API limits and access review',
        'Priority onboarding and support',
        'Full reports, evidence and exports',
        'Commercial terms by order form',
      ],
      badge: '',
      cta_label: 'Talk to sales',
      checkout_ready: false,
      api_access: true,
      full_report: true,
      featured: false,
    },
  ];
}

export function HomePage() {
  const navigate = useNavigate();

  const sessionQuery = useQuery({
    queryKey: ['auth-session'],
    queryFn: api.authSession,
    staleTime: 60_000,
    retry: false,
  });
  const modulesQuery = useQuery({
    queryKey: ['modules'],
    queryFn: api.modules,
    staleTime: 5 * 60_000,
  });
  const plansQuery = useQuery({
    queryKey: ['plans'],
    queryFn: api.plans,
    staleTime: 5 * 60_000,
    retry: false,
  });

  const [jobId, setJobId] = useState(() => window.sessionStorage.getItem('vulncult.activeAssessment') ?? '');
  const queryClient = useQueryClient();

  const mutation = useMutation({
    mutationFn: api.verify,
    onSuccess: (run) => {
      saveRunLocally(run);
      navigate(`/runs/${run.id}`);
    },
  });

  const queueMutation = useMutation({
    mutationFn: (p: VerifyPayload) => api.createAssessment(p),
    onSuccess: (job) => {
      window.sessionStorage.setItem('vulncult.activeAssessment', job.id);
      setJobId(job.id);
    },
  });

  const job = useQuery({
    queryKey: ['assessment-job', jobId],
    queryFn: () => api.assessmentJob(jobId),
    enabled: Boolean(jobId),
    refetchInterval: (query) => {
      const status = query.state.data?.status;
      return status === 'succeeded' || status === 'failed' ? false : 1500;
    },
  });

  const cancelMutation = useMutation({
    mutationFn: (id: string) => api.cancelAssessment(id),
    onSuccess: () => {
      window.sessionStorage.removeItem('vulncult.activeAssessment');
      setJobId('');
      queryClient.invalidateQueries({ queryKey: ['assessment-job'] });
    },
  });

  useEffect(() => {
    if (job.data?.status === 'succeeded' && job.data.run_id) {
      window.sessionStorage.removeItem('vulncult.activeAssessment');
      navigate(`/runs/${job.data.run_id}`);
    }
  }, [job.data, navigate]);

  const modules = modulesQuery.data?.modules ?? [];
  const fullAccess = Boolean(sessionQuery.data?.entitlements?.full_report);
  const availableProfiles: ScanProfile[] = fullAccess
    ? ['full', 'web', 'transport', 'exposure', 'email', 'edge', 'infrastructure', 'php']
    : ['free'];
  const featuredModules = featuredModuleIds
    .map((id) => modules.find((module) => module.id === id))
    .filter((module): module is (typeof modules)[number] => Boolean(module));
  const plans = plansQuery.data?.plans?.length ? plansQuery.data.plans : fallbackPlans();

  function handleRun(payload: VerifyPayload) {
    mutation.reset();
    mutation.mutate(payload);
  }

  function handleQueue(payload: VerifyPayload) {
    queueMutation.mutate(payload);
  }

  function planPath(plan: Plan) {
    if (plan.slug === 'business') return '/checkout/business';
    if (plan.slug === 'enterprise') return '/contact-sales';
    return '/#scanner';
  }

  const coverageDescription = modules.length
    ? `${modules.length} modules across web, transport, exposure and runtime layers.`
    : 'Bounded modules across web, transport, exposure and runtime layers.';

  return (
    <>
      <section id="scanner" className="relative scroll-mt-24 overflow-hidden border-b border-line bg-navy-900">
        <div className="hero-mesh absolute inset-0" aria-hidden="true" />
        <div className="hero-grid-lines absolute inset-0 opacity-80" aria-hidden="true" />
        <div className="pointer-events-none absolute -right-24 top-1/2 hidden w-[560px] -translate-y-1/2 opacity-60 xl:block" aria-hidden="true">
          <SecurityRadar className="w-full text-white/35" />
        </div>
        <Container className="relative py-10 lg:py-14">
          <div className="grid items-center gap-9 lg:grid-cols-[0.92fr_1.08fr] lg:gap-12">
            <div className="dark">
              <span className="status-pill">
                <span className="glow-dot" />
                External attack surface assessment
              </span>
              <h1 className="mt-5 max-w-xl text-balance text-[2rem] font-semibold leading-[1.05] tracking-[-0.045em] text-white sm:text-[2.55rem]">
                Find what&apos;s exposed.
                <br />
                <span className="text-gradient">Prove what&apos;s fixed.</span>
              </h1>
              <p className="mt-4 max-w-lg text-[0.9rem] leading-6 text-white/60">
                Bounded, non-destructive assessments with evidence you can verify. Scope is enforced
                before every request, and every finding states its confidence and limits.
              </p>
              <dl className="mt-8 grid max-w-lg grid-cols-3 gap-3 border-t border-white/10 pt-5">
                {[
                  ['42', 'modules'],
                  ['9', 'layers'],
                  ['0', 'exploit payloads'],
                ].map(([value, label]) => (
                  <div key={label}>
                    <dt className="metric-value text-[1.3rem] font-semibold leading-none text-white">{value}</dt>
                    <dd className="mt-1 text-[0.68rem] uppercase tracking-[0.12em] text-white/40">{label}</dd>
                  </div>
                ))}
              </dl>
              <p className="mt-5 inline-flex items-center gap-2 text-[0.72rem] text-white/45">
                <span className="glow-dot" />
                Free preview available · no card required
              </p>
            </div>

            <div className="relative">
              <div className="absolute -inset-3 rounded-[1.4rem] bg-gradient-to-br from-brand-400/20 via-transparent to-emerald-300/10 blur-2xl" aria-hidden="true" />
              <ScanForm
                key={sessionQuery.data?.authenticated ? 'authenticated' : 'anonymous'}
                loading={mutation.isPending || job.isLoading || Boolean(job.data?.status && !['succeeded', 'failed'].includes(job.data.status))}
                serverError={mutation.isError ? mutation.error.message : job.data?.status === 'failed' ? job.data.error || 'The assessment failed.' : null}
                onRun={fullAccess ? handleQueue : handleRun}
                profiles={availableProfiles}
                initialProfile={fullAccess ? 'full' : 'free'}
              />

              {job.data && job.data.status && !['succeeded', 'failed'].includes(job.data.status) ? (
                <ScanProgressScreen
                  progress={job.data.progress}
                  stage={job.data.stage}
                  currentModule={job.data.current_module}
                  totalModules={job.data.total_modules}
                  estimatedTimeRemaining={job.data.estimated_time_remaining}
                  modulesCompleted={job.data.modules_completed}
                  onCancel={() => cancelMutation.mutate(jobId)}
                />
              ) : null}
            </div>
          </div>
        </Container>
      </section>

      <section className="border-y border-line bg-surface py-10 sm:py-12">
        <Container>
          <SectionHeading
            align="left"
            eyebrow="Assessment coverage"
            title="Coverage across the external attack surface."
            description={coverageDescription}
            action={
              <ButtonLink to="/modules" variant="secondary" size="sm">
                View all modules
                
              </ButtonLink>
            }
          />
          <div className="grid gap-4 md:grid-cols-3">
            {modulesQuery.isLoading ? (
              Array.from({ length: 3 }).map((_, index) => (
                <div
                  key={index}
                  className="h-[120px] animate-pulse border border-line bg-surface"
                  aria-hidden="true"
                />
              ))
            ) : modulesQuery.isError ? (
              <div className="border border-red-200 bg-red-50 p-6 text-sm font-medium text-red-700 dark:border-red-500/25 dark:bg-red-500/10 dark:text-red-300 md:col-span-3">
                The module catalog is temporarily unavailable. Refresh the page or open the module
                page to retry.
              </div>
            ) : (
              featuredModules.map((module) => (
                <article
                  key={module.id}
                  className="surface-card p-4"
                >
                  <h3 className="font-semibold text-[0.85rem] tracking-tight text-ink">
                    {module.name}
                  </h3>
                  <p className="mt-1.5 text-[0.78rem] leading-5 text-muted">
                    {module.description}
                  </p>
                </article>
              ))
            )}
          </div>
        </Container>
      </section>

      <section className="py-10 sm:py-12">
        <Container className="grid gap-8 lg:grid-cols-[0.9fr_1.1fr] lg:items-center lg:gap-12">
          <div>
            <h2 className="font-display text-[1.15rem] font-semibold tracking-normal text-ink sm:text-[1.25rem]">
              Evidence over alert volume.
            </h2>
            <p className="mt-2 max-w-lg text-[0.875rem] leading-6 text-muted">
              Findings limited to what each check can establish.
            </p>
            <ButtonLink to="/platform" variant="secondary" size="sm" className="mt-4">
              Review the method
              
            </ButtonLink>
          </div>
          <div className="grid gap-3 sm:grid-cols-2">
            {proofPoints.map((point) => (
              <div
                key={point.title}
                className="surface-card p-4"
              >
                <h3 className="font-semibold text-[0.85rem] tracking-tight text-ink">
                  {point.title}
                </h3>
                <p className="mt-1 text-[0.78rem] leading-5 text-muted">{point.text}</p>
              </div>
            ))}
          </div>
        </Container>
      </section>

      {/* Compact pricing strip, fed by the same /api/plans endpoint the
          pricing page uses so the numbers cannot drift apart. */}
      <section className="border-y border-line bg-surface py-10 sm:py-12">
        <Container>
          <SectionHeading
            align="left"
            eyebrow="Pricing"
            title="Start free. Upgrade when it matters."
            description="No per-seat pricing, no surprise scan fees, and no card required to run the first check."
            action={
              <ButtonLink to="/pricing" variant="secondary" size="sm">
                Full comparison
                
              </ButtonLink>
            }
          />
          <div className="grid gap-4 md:grid-cols-3">
            {plans.map((plan) => (
              <article
                key={plan.slug}
                className={cn(
                  'flex flex-col p-4 border',
                  plan.featured
                    ? 'border-brand-500 bg-surface'
                    : 'border-line bg-surface',
                )}
              >
                <div className="flex items-center justify-between gap-3">
                  <h3 className="font-semibold text-[0.85rem] tracking-tight text-ink">
                    {plan.name}
                  </h3>
                  {plan.badge ? (
                    <span className="border border-brand-200 bg-brand-50 px-1.5 py-0.5 text-[0.6875rem] font-semibold text-brand-700 dark:border-brand-500/30 dark:bg-brand-500/10 dark:text-brand-300">
                      {plan.badge}
                    </span>
                  ) : null}
                </div>
                <div className="mt-3 flex items-end gap-1">
                  <span className="font-display text-[1.25rem] font-semibold leading-none tracking-tight text-ink">
                    {plan.price}
                  </span>
                  <span className="pb-0.5 text-[0.75rem] font-medium text-muted">
                    {plan.cadence}
                  </span>
                </div>
                <ul className="mt-4 flex-1 space-y-2 border-t border-line pt-4 text-[0.78rem]">
                  {plan.features.slice(0, 4).map((feature) => (
                    <li key={feature} className="flex items-start gap-2 leading-5 text-muted">
                      
                      {feature}
                    </li>
                  ))}
                </ul>
                <ButtonLink
                  to={planPath(plan)}
                  variant={plan.featured ? 'primary' : 'secondary'}
                  size="sm"
                  className="mt-5 w-full"
                >
                  {plan.cta_label}
                </ButtonLink>
              </article>
            ))}
          </div>
        </Container>
      </section>

      {/* FAQ accordion */}
      <section className="border-y border-line bg-surface-soft/60 py-10 sm:py-12">
        <Container className="grid gap-8 lg:grid-cols-[0.9fr_1.1fr] lg:items-start">
          <div>
            <p className="text-[0.75rem] font-semibold text-muted">FAQ</p>
            <h2 className="mt-2 font-display text-[1.15rem] font-semibold tracking-normal text-ink sm:text-[1.25rem]">
              Straight answers.
            </h2>
            <p className="mt-2 text-[0.875rem] leading-6 text-muted">
              Common questions about scope, evidence and how assessments work.
            </p>
            <ButtonLink to="/pricing" variant="secondary" size="sm" className="mt-4">
              See full pricing FAQ
              
            </ButtonLink>
          </div>
          <div className="space-y-2">
            {homeFaqs.map((faq) => (
              <details
                key={faq.question}
                className="group surface-card px-4 py-1"
              >
                <summary className="flex cursor-pointer list-none items-center justify-between gap-4 py-3 text-[0.85rem] font-medium text-ink [&::-webkit-details-marker]:hidden">
                  {faq.question}

                </summary>
                <p className="pb-3 text-[0.8rem] leading-5 text-muted">{faq.answer}</p>
              </details>
            ))}
          </div>
        </Container>
      </section>

      <section className="bg-navy-900 py-10 sm:py-12">
        <Container className="flex flex-col items-start justify-between gap-4 lg:flex-row lg:items-center">
          <div className="max-w-2xl">
            <h2 className="font-display text-[1.15rem] font-semibold tracking-normal text-white sm:text-[1.25rem]">
              Establish a verifiable baseline.
            </h2>
            <p className="mt-2 text-[0.875rem] text-white/70">
              Assess an authorized target. No installation required.
            </p>
          </div>
          <div className="flex flex-wrap gap-2">
            <ButtonAnchor href="#scanner" variant="light" size="sm">
              Start assessment
              
            </ButtonAnchor>
            <ButtonAnchor
              href="/pricing"
              size="sm"
              className="border border-white/20 bg-white/5 text-white hover:bg-white/10"
            >
              Compare plans
            </ButtonAnchor>
          </div>
        </Container>
      </section>
    </>
  );
}
