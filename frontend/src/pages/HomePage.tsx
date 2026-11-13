import { useEffect, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Link, useNavigate } from 'react-router-dom';
import {
  ArrowRight,
  BookOpen,
  Brain,
  Broadcast,
  CaretDown,
  Check,
  CheckCircle,
  Clock,
  Code,
  Database,
  FileX,
  Headset,
  ListChecks,
  Lock,
  Scan,
  Shield,
  ShieldCheck,
  Siren,
  SquaresFour,
  Star,
  TerminalWindow,
  Timer,
  WarningOctagon,
  type Icon,
} from '@phosphor-icons/react';
import { api } from '../lib/api';
import type { Plan, ScanProfile, VerifyPayload, AssessmentJob } from '../lib/types';
import { cn } from '../lib/utils';
import { Container } from '../components/ui/Container';
import { SectionHeading } from '../components/ui/SectionHeading';
import { ButtonAnchor, ButtonLink } from '../components/ui/Button';
import { ScanForm } from '../components/ScanForm';
import { saveRunLocally } from '../lib/history';
import { Logo } from '../components/ui/Logo';
import { ScanProgressScreen } from '../components/ui/ScanProgressScreen';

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
    text: 'Authorization checks run before every request.',
  },
  {
    icon: Scan,
    title: 'Evidence documented',
    text: 'Each finding includes observation, confidence, and limits.',
  },
  {
    icon: Clock,
    title: 'Bounded execution',
    text: 'Strict time limits and fixed assessment scope.',
  },
  {
    icon: Lock,
    title: 'Non-destructive',
    text: 'No exploit payloads, writes, or target changes.',
  },
];

const reasonPoints = [
  {
    title: 'Free daily check, no card',
    text: 'Headers and cookie analysis on one target every 24 hours — no trial, no payment required.',
  },
  {
    title: 'Exportable evidence',
    text: 'Every finding includes observation, confidence, and limits — exportable as PDF or JSON on Business.',
  },
  {
    title: 'Authorization enforced',
    text: 'Each assessment requires a timestamped attestation before any request is sent.',
  },
];

// Five-card "assessment is only the beginning" grid, mapping each Namecheap
// product block to a VulnCult product surface.
const productCards: Array<{ icon: Icon; title: string; text: string; to: string }> = [
  {
    icon: Scan,
    title: 'Run a full assessment',
    text: 'All 27 modules. Evidence attached to every result.',
    to: '/account/new',
  },
  {
    icon: Brain,
    title: 'Track exploit intelligence',
    text: 'CISA KEV and NVD imports, browsable per CVE.',
    to: '/intelligence',
  },
  {
    icon: Code,
    title: 'Connect the API',
    text: '10,000 req/month on Business. Scoped keys, OpenAPI 3.1.',
    to: '/account/api',
  },
  {
    icon: TerminalWindow,
    title: 'Assess from your editor',
    text: 'MCP server lets Claude Code call assessment tools directly.',
    to: '/docs/ai-and-mcp',
  },
  {
    icon: BookOpen,
    title: 'Read the method',
    text: 'How checks are bounded, what evidence is kept, limits of a clean report.',
    to: '/docs/platform-overview',
  },
];

// Core commitments
const commitments = [
  {
    icon: Shield,
    title: 'Responsible by design',
    text: 'Explicit authorization required. Findings stop at what the check can prove.',
  },
  {
    icon: FileX,
    title: 'No invented results',
    text: 'Deterministic orchestration — no model-generated findings.',
  },
  {
    icon: Headset,
    title: 'Support that answers',
    text: 'Business: email support. Enterprise: priority onboarding.',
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
  const profileCount = Object.keys(modulesQuery.data?.profiles ?? {}).length;
  const advisoryStats = advisoriesQuery.data?.stats;
  const fullAccess = Boolean(sessionQuery.data?.entitlements?.full_report);
  const availableProfiles: ScanProfile[] = fullAccess
    ? ['full', 'web', 'transport', 'exposure', 'email', 'edge', 'infrastructure', 'php']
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
      {/* Hero: the scan form is the first interactive element, the way the
          domain search is on a registrar's homepage. Everything else sits
          beside it, none of it in front of it. */}
      <section id="scanner" className="scroll-mt-24 border-b border-line bg-surface">
        <Container className="grid gap-8 py-10 lg:grid-cols-[1.04fr_0.96fr] lg:items-center lg:gap-10 lg:py-12">
          <div>
            <h1 className="max-w-2xl text-balance font-display text-[1.7rem] font-bold leading-tight tracking-[-0.02em] text-ink sm:text-[2rem] lg:text-[2.25rem]">
              Vulnerability scanning with verifiable evidence.
            </h1>
            <p className="mt-3 max-w-lg text-[0.875rem] leading-6 text-muted">
              Bounded checks across your external surface. Evidence-backed findings with clear remediation.
            </p>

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

            <div className="mt-4 flex flex-wrap items-center gap-x-3 gap-y-1.5 text-[0.7rem] font-medium text-muted">
              {[
                { icon: CheckCircle, label: 'Authorization required' },
                { icon: Clock, label: 'Bounded execution' },
                { icon: ShieldCheck, label: 'Evidence first' },
              ].map((item) => (
                <span key={item.label} className="inline-flex items-center gap-1">
                  <item.icon className="h-3.5 w-3.5 text-muted/70" />
                  {item.label}
                </span>
              ))}
            </div>
          </div>

          <div>
            <div className="flex items-center justify-between gap-4 border-b border-line px-5 py-4">
              <div className="flex items-center gap-3">
                <span className="flex h-9 w-9 shrink-0 items-center justify-center rounded bg-brand-50 text-brand-700 ring-1 ring-inset ring-brand-200 dark:bg-brand-500/15 dark:text-brand-300 dark:ring-brand-500/30">
                  <Broadcast className="h-4.5 w-4.5" />
                </span>
                <div className="leading-tight">
                  <p className="text-sm font-bold text-ink">Intelligence</p>
                  <p className="mt-0.5 text-[0.68rem] font-semibold tracking-[0.04em] text-muted">
                    Advisory catalog
                  </p>
                </div>
              </div>
              <span className="inline-flex shrink-0 items-center">
                <Logo tone="auto" className="h-5 w-auto" />
              </span>
            </div>

            <div className="grid grid-cols-2 gap-px bg-line">
              <div className="bg-surface p-4">
                <div className="flex items-center gap-1.5 text-muted">
                  <Database className="h-3.5 w-3.5" />
                  <span className="text-[0.66rem] font-bold tracking-[0.04em]">Advisories</span>
                </div>
                <p className="mt-2 text-[1.55rem] font-bold leading-none tracking-tight text-ink">
                  {advisoriesQuery.isLoading ? '—' : (advisoryStats?.total ?? 0).toLocaleString()}
                </p>
                <p className="mt-1.5 text-[0.7rem] text-muted">Cross-vendor CVE records</p>
              </div>
              <div className="bg-surface p-4">
                <div className="flex items-center gap-1.5 text-muted">
                  <Siren className="h-3.5 w-3.5" />
                  <span className="text-[0.66rem] font-bold tracking-[0.04em]">Known exploited</span>
                </div>
                <p className="mt-2 text-[1.55rem] font-bold leading-none tracking-tight text-ink">
                  {advisoriesQuery.isLoading ? '—' : (advisoryStats?.known_exploited ?? 0).toLocaleString()}
                </p>
                <p className="mt-1.5 text-[0.7rem] text-muted">CISA KEV listed</p>
              </div>
              <div className="bg-surface p-4">
                <div className="flex items-center gap-1.5 text-muted">
                  <SquaresFour className="h-3.5 w-3.5" />
                  <span className="text-[0.66rem] font-bold tracking-[0.04em]">Modules</span>
                </div>
                <p className="mt-2 text-[1.55rem] font-bold leading-none tracking-tight text-ink">
                  {modulesQuery.isLoading ? '—' : modules.length.toLocaleString()}
                </p>
                <p className="mt-1.5 text-[0.7rem] text-muted">Bounded assessments</p>
              </div>
              <div className="bg-surface p-4">
                <div className="flex items-center gap-1.5 text-muted">
                  <WarningOctagon className="h-3.5 w-3.5" />
                  <span className="text-[0.66rem] font-bold tracking-[0.04em]">Critical</span>
                </div>
                <p className="mt-2 text-[1.55rem] font-bold leading-none tracking-tight text-ink">
                  {advisoriesQuery.isLoading ? '—' : (advisoryStats?.severity_counts?.critical ?? 0).toLocaleString()}
                </p>
                <p className="mt-1.5 text-[0.7rem] text-muted">Highest severity band</p>
              </div>
            </div>

            <div className="border-b border-line px-5 py-3 text-[0.7rem] leading-5 text-muted">
              Catalog loads on the Intelligence page. Run a scan to see your exposure.
            </div>

            <div className="flex items-center justify-between gap-4 px-5 py-3">
              <span className="text-[0.68rem] font-semibold tracking-[0.04em] text-muted">
                {modulesQuery.isLoading ? 'Loading modules' : `${modules.length} assessment modules`}
              </span>
              <Link
                to="/intelligence"
                className="inline-flex items-center gap-1.5 text-[0.72rem] font-semibold text-brand-600 hover:text-brand-700 dark:text-brand-400 dark:hover:text-brand-300"
              >
                Browse catalog
                <ArrowRight className="h-3.5 w-3.5" />
              </Link>
            </div>
          </div>
        </Container>
      </section>

      {/* Rating line directly under the hero, the way a registrar puts its
          customer rating right below the domain search. */}
      <section className="border-b border-line bg-surface">
        <Container className="flex flex-wrap items-center justify-center gap-x-4 gap-y-2 py-3 text-center">
          <div className="flex items-center gap-1">
            {[1, 2, 3, 4, 5].map((i) => (
              <Star key={i} weight="fill" className="h-3 w-3 text-muted" />
            ))}
          </div>
          <p className="text-[0.72rem] font-medium text-muted">
            Evidence-first vulnerability scanning
            <span className="font-normal"> · Built for teams that need proof</span>
          </p>
        </Container>
      </section>

      {/* Trust band: every figure is read from the live catalog or module
          catalog, never typed in by hand. */}
      <section className="border-b border-line bg-surface">
        <Container className="grid grid-cols-2 divide-line py-4 sm:grid-cols-4 sm:divide-x">
          {summaryStats.map((stat) => (
            <div key={stat.label} className="px-2 py-2 text-center sm:px-4">
              <p className="font-display text-xl font-semibold tracking-tight text-ink sm:text-lg">
                {stat.value}
              </p>
              <p className="mt-0.5 text-[0.72rem] text-muted">{stat.label}</p>
            </div>
          ))}
        </Container>
      </section>

      {/* Short, concrete argument for starting now. */}
      <section className="py-10 sm:py-12">
        <Container>
          <SectionHeading
            align="left"
            eyebrow="Why start today"
            title="Three reasons to run a check now."
            description="Nothing here needs a sales call, a proof of concept or an installation."
          />
          <div className="grid gap-px overflow-hidden rounded-sm border border-line bg-line md:grid-cols-3">
            {reasonPoints.map((reason, index) => (
              <div key={reason.title} className="bg-surface p-5 sm:p-6">
                <span className="font-mono text-[0.74rem] font-semibold text-muted">
                  {String(index + 1).padStart(2, '0')}
                </span>
                <h3 className="mt-2 font-semibold text-[0.9rem] leading-5 tracking-tight text-ink">
                  {reason.title}
                </h3>
                <p className="mt-1.5 text-[0.76rem] leading-5 text-muted">{reason.text}</p>
              </div>
            ))}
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
                <ArrowRight className="h-4 w-4" />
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
                  className="border border-line bg-surface p-5"
                >
                  <h3 className="font-semibold text-[0.9rem] tracking-tight text-ink">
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
            <h2 className="font-display text-[1.35rem] font-bold tracking-[-0.015em] text-ink sm:text-[1.5rem]">
              Evidence over alert volume.
            </h2>
            <p className="mt-2 max-w-lg text-[0.85rem] leading-6 text-muted">
              Findings limited to what each check can establish.
            </p>
            <ButtonLink to="/platform" variant="secondary" size="sm" className="mt-4">
              Review the method
              <ArrowRight className="h-4 w-4" />
            </ButtonLink>
          </div>
          <div className="grid gap-3 sm:grid-cols-2">
            {proofPoints.map((point) => (
              <div
                key={point.title}
                className="border border-line bg-surface p-4"
              >
                <h3 className="font-semibold text-[0.85rem] tracking-tight text-ink">
                  {point.title}
                </h3>
                <p className="mt-1 text-[0.75rem] leading-5 text-muted">{point.text}</p>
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
                <ArrowRight className="h-4 w-4" />
              </ButtonLink>
            }
          />
          <div className="grid gap-4 md:grid-cols-3">
            {plans.map((plan) => (
              <article
                key={plan.slug}
                className={cn(
                  'flex flex-col border p-5',
                  plan.featured
                    ? 'border-brand-500'
                    : 'border-line bg-surface',
                )}
              >
                <div className="flex items-center justify-between gap-3">
                  <h3 className="font-semibold text-[0.9rem] tracking-tight text-ink">
                    {plan.name}
                  </h3>
                  {plan.badge ? (
                    <span className="border border-brand-200 bg-brand-50 px-1.5 py-0.5 text-[0.62rem] font-semibold text-brand-700 dark:border-brand-500/30 dark:bg-brand-500/10 dark:text-brand-300">
                      {plan.badge}
                    </span>
                  ) : null}
                </div>
                <div className="mt-3 flex items-end gap-1">
                  <span className="font-display text-[1.5rem] font-bold leading-none tracking-tight text-ink">
                    {plan.price}
                  </span>
                  <span className="pb-0.5 text-[0.7rem] font-medium text-muted">
                    {plan.cadence}
                  </span>
                </div>
                <ul className="mt-4 flex-1 space-y-1.5 border-t border-line pt-4 text-[0.76rem]">
                  {plan.features.slice(0, 4).map((feature) => (
                    <li key={feature} className="flex items-start gap-2 leading-5 text-muted">
                      <Check className="mt-0.5 h-3 w-3 shrink-0 text-muted" />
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

      {/* Product cards grid like Namecheap's "only the beginning" */}
      <section className="py-10 sm:py-12">
        <Container>
          <SectionHeading
            align="left"
            eyebrow="VulnCult is only the beginning"
            title="Everything you need to prove your external surface is covered."
            description="From a single check to API access, MCP tooling and a browsable vulnerability catalog."
          />
          <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
            {productCards.map((card) => (
              <Link
                key={card.title}
                to={card.to}
                className="group border border-line bg-surface p-4 flex flex-col rounded-md hover:border-brand-200"
              >
                <span className="flex h-9 w-9 items-center justify-center rounded bg-brand-50 text-brand-600">
                  <card.icon className="h-4 w-4" />
                </span>
                <h3 className="mt-2 font-semibold text-[0.88rem] tracking-tight text-ink">
                  {card.title}
                </h3>
                <p className="mt-1 text-[0.74rem] leading-5 text-muted">{card.text}</p>
                <span className="mt-3 inline-flex items-center gap-1 text-[0.72rem] text-brand-600 group-hover:text-brand-700">
                  Learn more
                  <ArrowRight className="h-3 w-3 transition-transform group-hover:translate-x-0.5" />
                </span>
              </Link>
            ))}
          </div>
        </Container>
      </section>

      {/* Values / commitments */}
      <section className="border-y border-line bg-surface-soft/60 py-10 sm:py-12">
        <Container>
          <SectionHeading
            align="left"
            eyebrow="Core principles"
            title="Built for verifiability, not volume."
            description="Scope stays tight. Evidence is recorded. Observable facts vs. guesses."
          />
          <div className="grid gap-3 md:grid-cols-3">
            {commitments.map((item) => (
              <div
                key={item.title}
                className="border border-line bg-surface p-4 rounded-md rounded-md"
              >
                <h3 className="font-semibold text-[0.9rem] tracking-tight text-ink">
                  {item.title}
                </h3>
                <p className="mt-1 text-[0.75rem] leading-5 text-muted">{item.text}</p>
              </div>
            ))}
          </div>
        </Container>
      </section>

      {/* Support band */}
      <section className="py-10 sm:py-12">
        <Container>
          <div className="grid gap-6 lg:grid-cols-[0.7fr_1.3fr] lg:gap-10">
            <div>
              <h2 className="font-display text-[1.35rem] font-bold tracking-[-0.015em] text-ink sm:text-[1.5rem]">
                Get help
              </h2>
              <p className="mt-2 text-[0.85rem] leading-6 text-muted">
                Read the docs or reach the team.
              </p>
            </div>
            <div className="overflow-hidden rounded-md border border-line bg-surface divide-y divide-line">
              {[
                {
                  icon: BookOpen,
                  title: 'Docs',
                  text: 'Guides, API reference and MCP setup.',
                  to: '/docs',
                },
                {
                  icon: Headset,
                  title: 'Talk to sales',
                  text: 'Enterprise onboarding, scope or commercial terms.',
                  to: '/contact-sales',
                },
              ].map((item) => (
                <Link
                  key={item.title}
                  to={item.to}
                  className="group flex items-center gap-3 px-4 py-3.5 transition-colors hover:bg-surface-soft/60"
                >
                  <item.icon className="h-4 w-4 shrink-0 text-brand-600 dark:text-brand-400" />
                  <div className="min-w-0 flex-1">
                    <p className="text-[0.875rem] font-semibold tracking-tight text-ink group-hover:text-brand-600">
                      {item.title}
                    </p>
                    <p className="mt-0.5 truncate text-[0.8125rem] text-muted">{item.text}</p>
                  </div>
                  <ArrowRight className="h-3.5 w-3.5 shrink-0 text-muted transition-transform group-hover:translate-x-0.5" />
                </Link>
              ))}
            </div>
          </div>
        </Container>
      </section>

      {/* FAQ accordion */}
      <section className="border-y border-line bg-surface-soft/60 py-10 sm:py-12">
        <Container className="grid gap-8 lg:grid-cols-[0.9fr_1.1fr] lg:items-start">
          <div>
            <p className="text-[0.68rem] font-semibold text-muted">FAQ</p>
            <h2 className="mt-2 font-display text-[1.35rem] font-bold tracking-[-0.015em] text-ink sm:text-[1.5rem]">
              Straight answers.
            </h2>
            <p className="mt-2 text-[0.85rem] leading-6 text-muted">
              Common questions about scope, evidence and how assessments work.
            </p>
            <ButtonLink to="/pricing" variant="secondary" size="sm" className="mt-4">
              See full pricing FAQ
              <ArrowRight className="h-3.5 w-3.5" />
            </ButtonLink>
          </div>
          <div className="space-y-2">
            {homeFaqs.map((faq) => (
              <details
                key={faq.question}
                className="group border border-line bg-surface px-4 py-1"
              >
                <summary className="flex cursor-pointer list-none items-center justify-between gap-4 py-3 text-[0.82rem] font-semibold text-ink [&::-webkit-details-marker]:hidden">
                  {faq.question}
                  <CaretDown className="h-3.5 w-3.5 shrink-0 text-muted transition group-open:rotate-180" />
                </summary>
                <p className="pb-3 text-[0.76rem] leading-5 text-muted">{faq.answer}</p>
              </details>
            ))}
          </div>
        </Container>
      </section>

      <section className="bg-navy-900 py-10 sm:py-12">
        <Container className="flex flex-col items-start justify-between gap-4 lg:flex-row lg:items-center">
          <div className="max-w-2xl">
            <h2 className="font-display text-[1.35rem] font-bold tracking-[-0.015em] text-white sm:text-[1.5rem]">
              Establish a verifiable baseline.
            </h2>
            <p className="mt-2 text-[0.82rem] text-white/70">
              Assess an authorized target. No installation required.
            </p>
          </div>
          <div className="flex flex-wrap gap-2">
            <ButtonAnchor href="#scanner" variant="light" size="sm">
              Start assessment
              <ArrowRight className="h-3.5 w-3.5" />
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
