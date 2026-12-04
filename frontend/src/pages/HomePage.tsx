import { Notice } from '../components/ui/Notice';
import { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { api } from '../lib/api';
import { cn } from '../lib/utils';
import { usePlans } from '../lib/plans';
import { PlanCard } from '../components/PlanCard';
import { FaqList } from '../components/FaqList';
import { Container } from '../components/ui/Container';
import { SectionHeading } from '../components/ui/SectionHeading';
import { ButtonAnchor, ButtonLink } from '../components/ui/Button';
import { AssessmentMap } from '../components/graphics/AssessmentMap';
import { ScanConsole } from '../components/ScanConsole';
import {
  BoundedGlyph,
  EvidenceGlyph,
  ReadOnlyGlyph,
  RingMotif,
  ScopeGlyph,
} from '../components/graphics/Glyphs';

const featuredModuleIds = ['headers', 'tls', 'exposure'];

const proofPoints = [
  {
    title: 'Scope enforced',
    Glyph: ScopeGlyph,
    text: 'Authorization checks run before every request.',
  },
  {
    title: 'Evidence documented',
    Glyph: EvidenceGlyph,
    text: 'Each finding includes observation, confidence, and limits.',
  },
  {
    title: 'Bounded execution',
    Glyph: BoundedGlyph,
    text: 'Strict time limits and fixed assessment scope.',
  },
  {
    title: 'Non-destructive',
    Glyph: ReadOnlyGlyph,
    text: 'Passive by default. Active checks are opt-in and never change or extract data.',
  },
];

const homeFaqs = [
  {
    question: 'What does a VulnCult assessment check?',
    answer:
      '40+ modules across web policy, transport, exposure, edge, email, runtime, network and AI-generated code, plus known-vulnerability matching: security headers, cookies, CORS, TLS, sensitive files, email authentication, open ports and more. Passive by default; active checks run only in the active and comprehensive profiles and never change or extract data. Authorized targets only.',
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

export function HomePage() {
  const [scanning, setScanning] = useState(false);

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
  const { plans, business } = usePlans();

  const modules = modulesQuery.data?.modules ?? [];
  const fullAccess = Boolean(sessionQuery.data?.entitlements?.full_report);
  const featuredModules = featuredModuleIds
    .map((id) => modules.find((module) => module.id === id))
    .filter((module): module is (typeof modules)[number] => Boolean(module));


  const coverageDescription = '40+ modules across web, transport, exposure, edge, email, runtime, network and AI-code layers.';

  return (
    <>
      <section id="scanner" className="instrument-grid scroll-mt-24 border-b border-line bg-surface">
        <Container
          className={cn(
            'relative grid gap-8 py-10 lg:py-14',
            scanning
              ? 'max-w-3xl'
              : 'lg:grid-cols-[minmax(0,1fr)_minmax(0,22rem)] lg:items-start lg:gap-12 xl:grid-cols-[minmax(0,1fr)_24rem]',
          )}
        >
          <div className="min-w-0">
          <h1 className="max-w-2xl text-balance font-display text-[1.625rem] font-semibold leading-[1.15] tracking-[-0.01em] text-ink sm:text-[2rem]">
            Vulnerability scanning with evidence.
          </h1>
          <p className="mt-3 max-w-xl text-[0.9rem] leading-6 text-muted">
            Point VulnCult at a site you're authorized to test. Every check is non-destructive, and
            every finding shows what was actually observed.
          </p>

          <ScanConsole
            key={sessionQuery.data?.authenticated ? 'authenticated' : 'anonymous'}
            className="mt-6"
            fullAccess={fullAccess}
            upgradePrice={business?.price}
            onPhaseChange={(phase) => setScanning(phase !== 'idle')}
          />
          </div>

          {scanning ? null : (
            <AssessmentMap className="mx-auto w-full max-w-sm lg:sticky lg:top-24 lg:mt-1 lg:max-w-none" />
          )}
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
              <Notice tone="error">The module catalog is temporarily unavailable. Refresh the page or open the module page to retry.</Notice>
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
                className="surface-card flex gap-3.5 p-4"
              >
                <point.Glyph className="size-10 shrink-0" />
                <div>
                  <h3 className="font-semibold text-[0.85rem] tracking-tight text-ink">
                    {point.title}
                  </h3>
                  <p className="mt-1 text-[0.78rem] leading-5 text-muted">{point.text}</p>
                </div>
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
              <PlanCard key={plan.slug} plan={plan} compact />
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
          <FaqList items={homeFaqs} />
        </Container>
      </section>

      <section className="relative overflow-hidden bg-navy-900 py-10 sm:py-12">
        <RingMotif className="pointer-events-none absolute -right-16 top-1/2 hidden size-[26rem] -translate-y-1/2 text-white/[0.09] md:block" />
        <Container className="relative flex flex-col items-start justify-between gap-4 lg:flex-row lg:items-center">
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
