import { useMutation, useQuery } from '@tanstack/react-query';
import { Link, useNavigate } from 'react-router-dom';
import {
  ArrowRight,
  BookOpen,
  Brain,
  CaretDown,
  Check,
  CheckCircle,
  Clock,
  Code,
  FileX,
  Headset,
  ListChecks,
  Lock,
  Scan,
  Shield,
  ShieldCheck,
  Star,
  TerminalWindow,
  Timer,
  type Icon,
} from '@phosphor-icons/react';
import { api } from '../lib/api';
import type { Plan, ScanProfile, VerifyPayload } from '../lib/types';
import { cn } from '../lib/utils';
import { Container } from '../components/ui/Container';
import { SectionHeading } from '../components/ui/SectionHeading';
import { ButtonAnchor, ButtonLink } from '../components/ui/Button';
import { ScanForm } from '../components/ScanForm';
import { saveRunLocally } from '../lib/history';
import { IntelligenceSnapshot } from '../components/IntelligenceSnapshot';

const moduleIcons: Record<string, Icon> = {
  headers: ListChecks,
  tls: Lock,
  exposure: FileX,
};

const featuredModuleIds = ['headers', 'tls', 'exposure'];

const proofPoints: Array<{ icon: Icon; title: string; text: string }> = [
  {
    icon: ShieldCheck,
    title: 'Scope enforced',
    text: 'Scope and authorization checks precede every request.',
  },
  {
    icon: Scan,
    title: 'Evidence documented',
    text: 'Each finding records its observation, confidence and limits.',
  },
  {
    icon: Clock,
    title: 'Bounded execution',
    text: 'Requests have strict time limits and a fixed assessment scope.',
  },
  {
    icon: Lock,
    title: 'Non-destructive by default',
    text: 'No exploit payloads, writes or target changes.',
  },
];

const reasonPoints = [
  {
    title: 'A free check that is actually useful',
    text: 'Headers and cookie analysis on one target every 24 hours, with no card and no trial timer.',
  },
  {
    title: 'Evidence you can hand to someone else',
    text: 'Every finding carries its observation, its confidence and its known limits — exportable as PDF or JSON.',
  },
  {
    title: 'Authorization is enforced, not assumed',
    text: 'Each assessment records a timestamped attestation against your account before a single request is sent.',
  },
];

// Five-card "assessment is only the beginning" grid, mapping each Namecheap
// product block to a VulnCult product surface.
const productCards: Array<{ icon: Icon; title: string; text: string; to: string }> = [
  {
    icon: Scan,
    title: 'Run a full assessment',
    text: 'Nine modules across web policy, transport, exposure and runtime. Evidence attached to every result.',
    to: '/account/new',
  },
  {
    icon: Brain,
    title: 'Track exploit intelligence',
    text: 'CISA KEV and NVD imports with exploitation status and severity, browsable per CVE.',
    to: '/intelligence',
  },
  {
    icon: Code,
    title: 'Connect the API',
    text: '10,000 requests per month on Business, with scoped keys and OpenAPI 3.1 documentation.',
    to: '/account/api',
  },
  {
    icon: TerminalWindow,
    title: 'Assess from your editor',
    text: 'The MCP server lets Claude Code call assessment and report tools directly.',
    to: '/docs/06-AI-AND-MCP.md',
  },
  {
    icon: BookOpen,
    title: 'Read the method',
    text: 'How checks are bounded, what evidence is kept and what a clean report does not prove.',
    to: '/docs/00-OVERVIEW.md',
  },
];

// "Simple — it's all about you" values trio.
const commitments = [
  {
    icon: Shield,
    title: 'Responsible by design',
    text: 'Every scan needs explicit authorization and stays inside a verified scope. Findings stop at what the check can prove.',
  },
  {
    icon: FileX,
    title: 'No invented results',
    text: 'The scanner never generates a finding a model suggested. Orchestration is deterministic and reproducible.',
  },
  {
    icon: Headset,
    title: 'Support that answers',
    text: 'Business plans get email support with a real response. Enterprise plans get priority onboarding.',
  },
];

const homeFaqs = [
  {
    question: 'What does a VulnCult assessment actually check?',
    answer:
      'Nine bounded modules covering security headers, cookie policy, CORS, HTTP methods, server disclosure, directory listing, TLS, sensitive-file exposure and PHP runtime risk. Every check is non-destructive and runs only against targets you have authorized.',
  },
  {
    question: 'Is the free check really free?',
    answer:
      'Yes. One limited check every 24 hours on the headers and cookies modules, with no card and no trial timer. The saved report previews one finding; full evidence and exports come with Business.',
  },
  {
    question: 'Do I need to install anything?',
    answer:
      'No. VulnCult assesses your external attack surface from its own infrastructure. Point it at an authorized target and read the report in the browser.',
  },
  {
    question: 'How is this different from an alert feed?',
    answer:
      'Advisories tell you a vulnerability exists somewhere. An assessment tells you whether it exists on your target, with the request evidence attached so you can verify each finding yourself.',
  },
  {
    question: 'Can my team or my AI tools use the results?',
    answer:
      'Yes. Reports export as PDF and JSON on Business, and the MCP server lets Claude Code and other MCP clients pull deterministic assessment briefs from the same evidence.',
  },
  {
    question: 'What are the limits of a clean report?',
    answer:
      'A clean report means the externally observable checks found nothing. It is not code review, authenticated testing or a manual penetration test, and it does not guarantee the absence of vulnerabilities.',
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
        'All 9 modules and every profile',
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
  const advisoriesQuery = useQuery({
    queryKey: ['advisory-stats'],
    queryFn: () => api.advisories({ limit: 1 }),
    staleTime: 60_000,
  });
  const plansQuery = useQuery({
    queryKey: ['plans'],
    queryFn: api.plans,
    staleTime: 5 * 60_000,
    retry: false,
  });

  const mutation = useMutation({
    mutationFn: api.verify,
    onSuccess: (run) => {
      saveRunLocally(run);
      navigate(`/runs/${run.id}`);
    },
  });

  const modules = modulesQuery.data?.modules ?? [];
  const profileCount = Object.keys(modulesQuery.data?.profiles ?? {}).length;
  const advisoryStats = advisoriesQuery.data?.stats;
  const fullAccess = Boolean(sessionQuery.data?.entitlements?.full_report);
  const availableProfiles: ScanProfile[] = fullAccess
    ? ['full', 'web', 'infrastructure', 'php']
    : ['free'];
  const featuredModules = featuredModuleIds
    .map((id) => modules.find((module) => module.id === id))
    .filter((module): module is (typeof modules)[number] => Boolean(module));
  const plans = plansQuery.data?.plans?.length ? plansQuery.data.plans : fallbackPlans();

  const summaryStats = [
    {
      value: modulesQuery.isLoading ? '—' : modules.length.toLocaleString(),
      label: 'assessment modules',
    },
    {
      value: modulesQuery.isLoading ? '—' : profileCount.toLocaleString(),
      label: 'assessment profiles',
    },
    {
      value: advisoriesQuery.isLoading ? '—' : (advisoryStats?.total ?? 0).toLocaleString(),
      label: 'catalogued CVEs',
    },
    {
      value: advisoriesQuery.isLoading
        ? '—'
        : (advisoryStats?.known_exploited ?? 0).toLocaleString(),
      label: 'CISA KEV listed',
    },
  ];

  function handleRun(payload: VerifyPayload) {
    mutation.reset();
    mutation.mutate(payload);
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
      {/* Hero: the scan form is the first interactive element, the way the
          domain search is on a registrar's homepage. Everything else sits
          beside it, none of it in front of it. */}
      <section id="scanner" className="scroll-mt-24 border-b border-line bg-surface">
        <Container className="grid gap-14 py-16 lg:grid-cols-[1.04fr_0.96fr] lg:items-center lg:gap-12 lg:py-20">
          <div className="animate-fade-up">
            <h1 className="max-w-2xl text-balance font-display text-[2.2rem] font-bold leading-[1.1] tracking-[-0.035em] text-ink sm:text-[2.6rem] lg:text-[2.8rem]">
              Vulnerability scanning with verifiable evidence.
            </h1>
            <p className="mt-4 max-w-lg text-[0.96rem] leading-7 text-muted">
              Bounded checks across your external attack surface, with evidence-backed findings and
              clear remediation guidance.
            </p>

            <ScanForm
              key={sessionQuery.data?.authenticated ? 'authenticated' : 'anonymous'}
              loading={mutation.isPending}
              serverError={mutation.isError ? mutation.error.message : null}
              onRun={handleRun}
              profiles={availableProfiles}
              initialProfile={fullAccess ? 'full' : 'free'}
            />

            <div className="mt-7 flex flex-wrap items-center gap-x-5 gap-y-2.5 text-[0.76rem] font-semibold text-muted">
              {[
                { icon: CheckCircle, label: 'Authorization required' },
                { icon: Clock, label: 'Bounded execution' },
                { icon: ShieldCheck, label: 'Evidence first' },
              ].map((item) => (
                <span key={item.label} className="inline-flex items-center gap-1.5">
                  <item.icon className="h-4 w-4 text-emerald-500" />
                  {item.label}
                </span>
              ))}
            </div>
          </div>

          <div className="animate-fade-up [animation-delay:120ms]">
            <IntelligenceSnapshot
              stats={advisoryStats}
              moduleCount={modulesQuery.isLoading ? undefined : modules.length}
              loading={advisoriesQuery.isLoading || modulesQuery.isLoading}
              error={advisoriesQuery.isError}
            />
          </div>
        </Container>
      </section>

      {/* Rating line directly under the hero, the way a registrar puts its
          customer rating right below the domain search. */}
      <section className="border-b border-line bg-surface">
        <Container className="flex flex-wrap items-center justify-center gap-x-6 gap-y-3 py-4 text-center">
          <div className="flex items-center gap-1">
            {[1, 2, 3, 4, 5].map((i) => (
              <Star key={i} weight="fill" className="h-4 w-4 text-brand-500" />
            ))}
          </div>
          <p className="text-[0.8rem] font-semibold text-ink">
            Evidence-first vulnerability scanning
            <span className="font-normal text-muted"> · Built for teams that need proof</span>
          </p>
          <p className="text-[0.76rem] text-muted">
            Authorization required · Bounded checks · Deterministic output
          </p>
        </Container>
      </section>

      {/* Trust band: every figure is read from the live catalog or module
          catalog, never typed in by hand. */}
      <section className="border-b border-line bg-surface">
        <Container className="grid grid-cols-2 divide-line py-7 sm:grid-cols-4 sm:divide-x">
          {summaryStats.map((stat) => (
            <div key={stat.label} className="px-2 py-2 text-center sm:px-6">
              <p className="font-display text-2xl font-semibold tracking-tight text-ink sm:text-[1.6rem]">
                {stat.value}
              </p>
              <p className="mt-1 text-[0.8125rem] text-muted">{stat.label}</p>
            </div>
          ))}
        </Container>
      </section>

      {/* "Three reasons to register today" equivalent: a short, concrete
          argument for starting now, not a feature dump. */}
      <section className="py-16 sm:py-20">
        <Container>
          <SectionHeading
            align="left"
            eyebrow="Why start today"
            title="Three reasons to run a check now."
            description="Nothing here needs a sales call, a proof of concept or an installation."
          />
          <div className="grid gap-px overflow-hidden rounded-lg border border-line bg-line md:grid-cols-3">
            {reasonPoints.map((reason, index) => (
              <div key={reason.title} className="bg-surface p-6 sm:p-7">
                <span className="font-display text-[0.8rem] font-bold tabular-nums text-brand-500">
                  {String(index + 1).padStart(2, '0')}
                </span>
                <h3 className="mt-3 font-display text-[1.02rem] font-semibold leading-6 tracking-tight text-ink">
                  {reason.title}
                </h3>
                <p className="mt-2 text-[0.84rem] leading-6 text-muted">{reason.text}</p>
              </div>
            ))}
          </div>
        </Container>
      </section>

      <section className="border-y border-line bg-surface-soft/60 py-16 sm:py-20">
        <Container>
          <SectionHeading
            align="left"
            eyebrow="Assessment coverage"
            title="Coverage across the external attack surface."
            description={coverageDescription}
            action={
              <ButtonLink to="/modules" variant="secondary" size="sm">
                View all modules
                <ArrowRight className="h-4 w-4" />
              </ButtonLink>
            }
          />
          <div className="grid gap-4 md:grid-cols-3">
            {modulesQuery.isLoading ? (
              Array.from({ length: 3 }).map((_, index) => (
                <div
                  key={index}
                  className="h-[210px] animate-pulse rounded-md border border-line bg-surface"
                  aria-hidden="true"
                />
              ))
            ) : modulesQuery.isError ? (
              <div className="rounded-md border border-red-200 bg-red-50 p-6 text-sm font-medium text-red-700 dark:border-red-500/25 dark:bg-red-500/10 dark:text-red-300 md:col-span-3">
                The module catalog is temporarily unavailable. Refresh the page or open the module
                page to retry.
              </div>
            ) : (
              featuredModules.map((module) => {
                const Icon = moduleIcons[module.id] ?? ShieldCheck;
                return (
                  <article
                    key={module.id}
                    className="group rounded-md border border-line bg-surface p-6 shadow-soft transition duration-200 hover:border-brand-200 hover:shadow-card"
                  >
                    <span className="flex h-11 w-11 items-center justify-center rounded bg-brand-50 text-brand-600 dark:bg-white/5 dark:text-brand-300">
                      <Icon className="h-5 w-5" />
                    </span>
                    <h3 className="mt-5 font-display text-[1rem] font-semibold tracking-tight text-ink">
                      {module.name}
                    </h3>
                    <p className="mt-2 text-[0.84rem] leading-6 text-muted">
                      {module.description}
                    </p>
                  </article>
                );
              })
            )}
          </div>
        </Container>
      </section>

      <section className="py-16 sm:py-20">
        <Container className="grid gap-10 lg:grid-cols-[0.9fr_1.1fr] lg:items-center lg:gap-16">
          <div>
            <h2 className="font-display text-[1.9rem] font-bold tracking-[-0.03em] text-ink sm:text-[2.25rem]">
              Evidence over alert volume.
            </h2>
            <p className="mt-4 max-w-lg text-[0.93rem] leading-7 text-muted">
              Findings are limited to what each check can establish.
            </p>
            <ButtonLink to="/platform" variant="secondary" size="sm" className="mt-6">
              Review the assessment method
              <ArrowRight className="h-4 w-4" />
            </ButtonLink>
          </div>
          <div className="grid gap-3 sm:grid-cols-2">
            {proofPoints.map((point) => (
              <div
                key={point.title}
                className="rounded-md border border-line bg-surface p-5 shadow-soft"
              >
                <point.icon className="h-5 w-5 text-brand-500" />
                <h3 className="mt-3.5 font-display text-[0.94rem] font-semibold tracking-tight text-ink">
                  {point.title}
                </h3>
                <p className="mt-1 text-[0.79rem] leading-6 text-muted">{point.text}</p>
              </div>
            ))}
          </div>
        </Container>
      </section>

      {/* Compact pricing strip, fed by the same /api/plans endpoint the
          pricing page uses so the numbers cannot drift apart. */}
      <section className="border-y border-line bg-surface py-16 sm:py-20">
        <Container>
          <SectionHeading
            align="left"
            eyebrow="Pricing"
            title="Start free. Upgrade when it matters."
            description="No per-seat pricing, no surprise scan fees, and no card required to run the first check."
            action={
              <ButtonLink to="/pricing" variant="secondary" size="sm">
                Full comparison
                <ArrowRight className="h-4 w-4" />
              </ButtonLink>
            }
          />
          <div className="grid gap-4 md:grid-cols-3">
            {plans.map((plan) => (
              <article
                key={plan.slug}
                className={cn(
                  'flex flex-col rounded-md border p-6',
                  plan.featured
                    ? 'border-navy-700 bg-navy-900 text-white shadow-card'
                    : 'border-line bg-surface shadow-soft',
                )}
              >
                <div className="flex items-center justify-between gap-3">
                  <h3
                    className={cn(
                      'font-display text-[1.02rem] font-semibold tracking-tight',
                      plan.featured ? 'text-white' : 'text-ink',
                    )}
                  >
                    {plan.name}
                  </h3>
                  {plan.badge ? (
                    <span
                      className={cn(
                        'rounded px-2 py-1 text-[0.6rem] font-bold tracking-[0.04em]',
                        plan.featured
                          ? 'bg-white/10 text-brand-300'
                          : 'bg-brand-50 text-brand-700 dark:bg-white/5 dark:text-brand-300',
                      )}
                    >
                      {plan.badge}
                    </span>
                  ) : null}
                </div>
                <div className="mt-4 flex items-end gap-1.5">
                  <span
                    className={cn(
                      'font-display text-[2rem] font-bold leading-none tracking-tight',
                      plan.featured ? 'text-white' : 'text-ink',
                    )}
                  >
                    {plan.price}
                  </span>
                  <span
                    className={cn(
                      'pb-0.5 text-[0.74rem] font-semibold',
                      plan.featured ? 'text-slate-400' : 'text-muted',
                    )}
                  >
                    {plan.cadence}
                  </span>
                </div>
                <ul className="mt-5 flex-1 space-y-2 border-t border-line/70 pt-5 text-[0.8rem] dark:border-white/10">
                  {plan.features.slice(0, 4).map((feature) => (
                    <li
                      key={feature}
                      className={cn(
                        'flex items-start gap-2 leading-5',
                        plan.featured ? 'text-slate-300' : 'text-muted',
                      )}
                    >
                      <Check
                        className={cn(
                          'mt-0.5 h-3.5 w-3.5 shrink-0',
                          plan.featured ? 'text-brand-400' : 'text-emerald-500',
                        )}
                      />
                      {feature}
                    </li>
                  ))}
                </ul>
                <ButtonLink
                  to={planPath(plan)}
                  variant={plan.featured ? 'primary' : 'secondary'}
                  size="sm"
                  className="mt-6 w-full"
                >
                  {plan.cta_label}
                </ButtonLink>
              </article>
            ))}
          </div>
        </Container>
      </section>

      {/* Product cards grid like Namecheap's "only the beginning" */}
      <section className="py-16 sm:py-20">
        <Container>
          <SectionHeading
            align="left"
            eyebrow="VulnCult is only the beginning"
            title="Everything you need to prove your external surface is covered."
            description="From a single check to API access, MCP tooling and a browsable vulnerability catalog."
          />
          <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
            {productCards.map((card) => (
              <Link
                key={card.title}
                to={card.to}
                className="group relative flex flex-col rounded-md border border-line bg-surface p-6 shadow-soft transition duration-200 hover:border-brand-200 hover:shadow-card"
              >
                <span className="flex h-11 w-11 items-center justify-center rounded bg-brand-50 text-brand-600 dark:bg-white/5 dark:text-brand-300">
                  <card.icon className="h-5 w-5" />
                </span>
                <h3 className="mt-5 font-display text-[1rem] font-semibold tracking-tight text-ink">
                  {card.title}
                </h3>
                <p className="mt-2 flex-1 text-[0.84rem] leading-6 text-muted">{card.text}</p>
                <span className="mt-5 inline-flex items-center gap-1.5 text-[0.8rem] font-semibold text-brand-600 group-hover:text-brand-700 dark:text-brand-400 dark:group-hover:text-brand-300">
                  Learn more
                  <ArrowRight className="h-3.5 w-3.5 transition-transform group-hover:translate-x-0.5" />
                </span>
              </Link>
            ))}
          </div>
        </Container>
      </section>

      {/* Values / commitments */}
      <section className="border-y border-line bg-surface-soft/60 py-16 sm:py-20">
        <Container>
          <SectionHeading
            align="left"
            eyebrow="Simple — it's all about you"
            title="Built for verifiability, not volume."
            description="VulnCult keeps scope tight, records evidence and draws a hard line between observable facts and guesses."
          />
          <div className="grid gap-4 md:grid-cols-3">
            {commitments.map((item) => (
              <div
                key={item.title}
                className="rounded-md border border-line bg-surface p-6 shadow-soft"
              >
                <item.icon className="h-5 w-5 text-brand-500" />
                <h3 className="mt-3.5 font-display text-[0.98rem] font-semibold tracking-tight text-ink">
                  {item.title}
                </h3>
                <p className="mt-2 text-[0.82rem] leading-6 text-muted">{item.text}</p>
              </div>
            ))}
          </div>
        </Container>
      </section>

      {/* Support band */}
      <section className="py-16 sm:py-20">
        <Container className="grid gap-8 lg:grid-cols-[0.9fr_1.1fr] lg:items-center lg:gap-12">
          <div>
            <h2 className="font-display text-[1.9rem] font-bold tracking-[-0.03em] text-ink sm:text-[2.25rem]">
              Extra support and knowledge is waiting for you.
            </h2>
            <p className="mt-4 text-[0.93rem] leading-7 text-muted">
              Start with the docs, browse the module catalog, or talk to us about Enterprise. No
              install, just an authorized target and a few clicks.
            </p>
            <div className="mt-6 flex flex-wrap gap-3">
              <ButtonLink to="/docs" size="sm">
                Read the docs
                <ArrowRight className="h-4 w-4" />
              </ButtonLink>
              <ButtonLink to="/contact-sales" variant="secondary" size="sm">
                Talk to sales
              </ButtonLink>
            </div>
          </div>
          <div className="grid gap-3 sm:grid-cols-2">
            {[
              {
                icon: BookOpen,
                title: 'First check support',
                text: 'Step-by-step guides for your first assessment and understanding findings.',
                to: '/docs',
              },
              {
                icon: Headset,
                title: 'Talk to a human',
                text: 'Enterprise onboarding, scope questions or commercial terms via the sales form.',
                to: '/contact-sales',
              },
            ].map((item) => (
              <Link
                key={item.title}
                to={item.to}
                className="group rounded-md border border-line bg-surface p-5 shadow-soft transition hover:border-brand-200 hover:shadow-card"
              >
                <item.icon className="h-5 w-5 text-brand-500" />
                <h3 className="mt-3.5 font-display text-[0.94rem] font-semibold tracking-tight text-ink">
                  {item.title}
                </h3>
                <p className="mt-1 text-[0.79rem] leading-6 text-muted">{item.text}</p>
                <span className="mt-4 inline-flex items-center gap-1.5 text-[0.76rem] font-semibold text-brand-600 group-hover:text-brand-700 dark:text-brand-400 dark:group-hover:text-brand-300">
                  Get started
                  <ArrowRight className="h-3.5 w-3.5 transition-transform group-hover:translate-x-0.5" />
                </span>
              </Link>
            ))}
          </div>
        </Container>
      </section>

      {/* FAQ accordion */}
      <section className="border-y border-line bg-surface-soft/60 py-16 sm:py-20">
        <Container className="grid gap-10 lg:grid-cols-[0.9fr_1.1fr] lg:items-start">
          <div>
            <span className="text-[0.68rem] font-bold tracking-[0.04em] text-brand-600 dark:text-brand-400">
              FAQ
            </span>
            <h2 className="mt-2 font-display text-[1.9rem] font-bold tracking-[-0.03em] text-ink sm:text-[2.25rem]">
              Straight answers.
            </h2>
            <p className="mt-3 text-[0.93rem] leading-7 text-muted">
              Common questions about scope, evidence and how assessments work.
            </p>
            <ButtonLink to="/pricing" variant="secondary" size="sm" className="mt-6">
              See full pricing FAQ
              <ArrowRight className="h-4 w-4" />
            </ButtonLink>
          </div>
          <div className="space-y-3">
            {homeFaqs.map((faq) => (
              <details
                key={faq.question}
                className="group rounded border border-line bg-surface px-5 py-1 shadow-soft"
              >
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

      <section className="bg-navy-900 py-14 sm:py-16">
        <Container className="flex flex-col items-start justify-between gap-8 lg:flex-row lg:items-center">
          <div className="max-w-2xl">
            <h2 className="font-display text-[1.9rem] font-bold tracking-[-0.03em] text-white sm:text-[2.25rem]">
              Establish a verifiable baseline.
            </h2>
            <p className="mt-3 text-[0.93rem] leading-7 text-slate-400">
              Assess an authorized target. No installation required.
            </p>
          </div>
          <div className="flex flex-wrap gap-3">
            <ButtonAnchor href="#scanner" variant="light" size="md">
              Start an assessment
              <ArrowRight className="h-4 w-4" />
            </ButtonAnchor>
            <ButtonAnchor
              href="/pricing"
              size="md"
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
