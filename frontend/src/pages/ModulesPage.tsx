import { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import {
  CheckCircle,
  CursorClick,
  FileCode,
  Gauge,
  GlobeHemisphereWest,
  HardDrives,
  Lock,
  Scan,
  ShieldCheck,
  Stack,
  Terminal,
  Wrench,
  type Icon,
} from '@phosphor-icons/react';
import { api } from '../lib/api';
import { Container } from '../components/ui/Container';
import { PageHero } from '../components/ui/PageHero';
import { SectionHeading } from '../components/ui/SectionHeading';
import { ModuleGrid } from '../components/ModuleGrid';

const profiles: Array<{ icon: Icon; name: string; description: string }> = [
  {
    icon: Stack,
    name: 'Full assessment',
    description: 'Every module in the catalog. Recommended for initial and periodic reviews.',
  },
  {
    icon: GlobeHemisphereWest,
    name: 'Web application',
    description: 'Headers, cookies, CORS, methods, disclosure and directory listing.',
  },
  {
    icon: HardDrives,
    name: 'Infrastructure',
    description: 'Transport security, method exposure, server banners and sensitive files.',
  },
  {
    icon: Terminal,
    name: 'PHP runtime',
    description: 'Runtime version exposure and PHP2Shell CVE checks only.',
  },
];

const steps: Array<{ icon: Icon; number: string; title: string; text: string }> = [
  {
    icon: CursorClick,
    number: '01',
    title: 'Choose a target and profile',
    text: 'Enter an authorized URL and select a profile. Scope is enforced first.',
  },
  {
    icon: Scan,
    number: '02',
    title: 'Run safe, bounded checks',
    text: 'Each module inspects a defined layer without modifying the target.',
  },
  {
    icon: Wrench,
    number: '03',
    title: 'Review evidence and fix',
    text: 'Review prioritized findings and export the report as JSON.',
  },
];

const principles = [
  'No exploit payloads',
  'No third-party data transfer',
  'No hidden scope expansion',
];

export function ModulesPage() {
  const [category, setCategory] = useState('all');
  const modules = useQuery({
    queryKey: ['modules'],
    queryFn: api.modules,
    staleTime: 5 * 60_000,
  });
  const moduleCount = modules.data?.modules.length;

  return (
    <>
      <PageHero
        eyebrow="Module catalog"
        title="A structured catalog of security checks."
        description={
          moduleCount
            ? `${moduleCount} modules across web, transport, exposure and runtime layers. PHP2Shell is one runtime module. All checks are bounded and evidence-based.`
            : 'Bounded modules across web, transport, exposure and runtime layers. PHP2Shell is one runtime module.'
        }
      />

      <section className="border-b border-line bg-surface">
        <Container className="grid gap-4 py-8 sm:grid-cols-2 lg:grid-cols-4">
          {profiles.map((profile) => (
            <div key={profile.name} className="flex gap-3">
              <span className="flex h-10 w-10 shrink-0 items-center justify-center rounded bg-brand-50 text-brand-600 dark:bg-white/5 dark:text-brand-300">
                <profile.icon className="h-[18px] w-[18px]" />
              </span>
              <div>
                <p className="text-[0.84rem] font-bold text-ink">{profile.name}</p>
                <p className="mt-0.5 text-[0.76rem] leading-5 text-muted">{profile.description}</p>
              </div>
            </div>
          ))}
        </Container>
      </section>

      <section className="py-14 sm:py-16">
        <Container>
          {modules.isLoading ? (
            <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
              {Array.from({ length: 6 }).map((_, index) => (
                <div
                  key={index}
                  className="h-[230px] animate-pulse rounded-md border border-line bg-surface"
                  aria-hidden="true"
                />
              ))}
            </div>
          ) : modules.isError ? (
            <div className="rounded-md border border-red-200 bg-red-50 p-6 text-sm font-medium text-red-700 dark:border-red-500/25 dark:bg-red-500/10 dark:text-red-300">
              Could not load the module catalog. Refresh the page and try again.
            </div>
          ) : (
            <ModuleGrid
              modules={modules.data?.modules ?? []}
              category={category}
              onCategoryChange={setCategory}
            />
          )}
        </Container>
      </section>

      <section id="how" className="scroll-mt-24 border-y border-line bg-surface-soft/60 py-14 sm:py-16">
        <Container>
          <SectionHeading
            eyebrow="Methodology"
            title="A three-step assessment workflow."
          />
          <div className="grid gap-4 lg:grid-cols-3">
            {steps.map((step) => (
              <article
                key={step.number}
                className="relative overflow-hidden rounded-md border border-line bg-surface p-6 shadow-soft"
              >
                <span className="pointer-events-none absolute -right-2 -top-5 font-display text-[5.5rem] font-bold tracking-tighter text-brand-500/[0.06]">
                  {step.number}
                </span>
                <span className="relative flex h-12 w-12 items-center justify-center rounded-md bg-navy-900 text-white dark:bg-white/10">
                  <step.icon className="h-5 w-5" />
                </span>
                <span className="relative mt-5 block text-[0.68rem] font-bold tracking-[0.04em] text-brand-600 dark:text-brand-400">
                  Step {step.number}
                </span>
                <h2 className="relative mt-1.5 font-display text-[1.05rem] font-semibold tracking-tight text-ink">
                  {step.title}
                </h2>
                <p className="relative mt-2 text-[0.85rem] leading-6 text-muted">{step.text}</p>
              </article>
            ))}
          </div>
        </Container>
      </section>

      <section className="py-14 sm:py-16">
        <Container className="grid gap-10 lg:grid-cols-2 lg:items-center lg:gap-16">
          <div>
            <span className="text-[0.7rem] font-bold tracking-[0.04em] text-brand-600 dark:text-brand-400">
              Operating principles
            </span>
            <h2 className="mt-3 font-display text-[1.9rem] font-bold tracking-[-0.03em] text-ink sm:text-[2.25rem]">
              Safety controls are part of the platform.
            </h2>
            <p className="mt-4 max-w-lg text-[0.93rem] leading-7 text-muted">
              Exposure is verified without exploitation. Targets outside the approved scope are
              rejected.
            </p>
            <ul className="mt-6 grid gap-3 sm:grid-cols-2">
              {principles.map((principle) => (
                <li key={principle} className="flex items-start gap-2 text-[0.84rem] font-medium text-muted-strong">
                  <CheckCircle className="mt-0.5 h-4 w-4 shrink-0 text-emerald-500" />
                  {principle}
                </li>
              ))}
            </ul>
          </div>
          <div className="rounded-md border border-line bg-surface p-6 shadow-card sm:p-7">
            <div className="flex items-center justify-between border-b border-line pb-4">
              <div>
                <p className="text-[0.68rem] font-bold tracking-[0.04em] text-muted">
                  Finding anatomy
                </p>
                <p className="mt-1 text-sm font-bold text-ink">Consistent evidence fields</p>
              </div>
              <span className="rounded border border-line bg-surface-soft px-2.5 py-1 text-[0.65rem] font-bold tracking-[0.04em] text-muted-strong">
                Evidence
              </span>
            </div>
            <dl className="mt-4 space-y-3.5 text-[0.82rem]">
              {[
                ['Observation', 'The measured response, header, file or runtime signal.'],
                ['Source', 'The endpoint and request that produced the observation.'],
                ['Confidence', 'What the check can establish, and what it cannot.'],
                ['Remediation', 'A concrete next step with an authoritative reference.'],
              ].map(([label, value]) => (
                <div key={label} className="flex justify-between gap-6 border-b border-line/70 pb-3 last:border-0 last:pb-0">
                  <dt className="font-medium text-muted">{label}</dt>
                  <dd className="text-right font-semibold text-ink">{value}</dd>
                </div>
              ))}
            </dl>
            <p className="mt-5 rounded bg-surface-soft px-4 py-3 text-[0.78rem] leading-6 text-muted">
              Every report uses the same evidence structure, so a finding can be reviewed
              without guessing what was measured.
            </p>
          </div>
        </Container>
      </section>
    </>
  );
}
