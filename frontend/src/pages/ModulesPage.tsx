import { Notice } from '../components/ui/Notice';
import { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { api } from '../lib/api';
import { Container } from '../components/ui/Container';
import { PageHero } from '../components/ui/PageHero';
import { SectionHeading } from '../components/ui/SectionHeading';
import { ModuleGrid } from '../components/ModuleGrid';
import { profileMeta } from '../components/ScanForm';
import type { ScanProfile } from '../lib/types';
import { ButtonLink } from '../components/ui/Button';

const featuredProfiles: ScanProfile[] = ['full', 'web', 'transport', 'exposure'];

const ADVANCED = new Set(['Network', 'Active', 'AI code']);

/** One dot per catalog module; the profile's modules are lit. */
function CoverageDial({ all, included }: { all: string[]; included: Set<string> }) {
  const r = 22;
  return (
    <svg viewBox="0 0 56 56" className="size-14 shrink-0" aria-hidden="true">
      <circle cx="28" cy="28" r={r} fill="none" stroke="var(--line)" strokeDasharray="1 3" />
      {all.map((id, i) => {
        const a = (i / all.length) * Math.PI * 2 - Math.PI / 2;
        const on = included.has(id);
        return (
          <circle
            key={id}
            cx={28 + r * Math.cos(a)}
            cy={28 + r * Math.sin(a)}
            r={on ? 2.1 : 1.4}
            fill={on ? 'var(--brand-500)' : 'var(--line-strong)'}
            opacity={on ? 1 : 0.55}
          />
        );
      })}
      <text x="28" y="31.5" textAnchor="middle" fontSize="10" fontWeight="600" fill="var(--ink)">
        {included.size}
      </text>
    </svg>
  );
}


const steps: Array<{ number: string; title: string; text: string }> = [
  {
    number: '01',
    title: 'Choose a target and profile',
    text: 'Enter an authorized URL and select a profile. Scope is enforced first.',
  },
  {
    number: '02',
    title: 'Run safe, bounded checks',
    text: 'Each module inspects a defined layer without modifying the target.',
  },
  {
    number: '03',
    title: 'Review evidence and fix',
    text: 'Review prioritized findings and export the report as JSON.',
  },
];

const principles = [
  'Passive by default, active checks opt-in',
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
  const catalog = modules.data?.modules ?? [];
  const externalIds = catalog.filter((m) => !ADVANCED.has(m.category)).map((m) => m.id);
  const advancedCount = catalog.length - externalIds.length;

  return (
    <>
      <PageHero
        eyebrow="Module catalog"
        title="A structured catalog of security checks."
        description={
          catalog.length
            ? `${externalIds.length} external modules across web, transport, exposure, edge, email and runtime${advancedCount ? `, plus ${advancedCount} network, active and AI-code checks` : ''}. Every check is bounded and records its evidence.`
            : '40+ modules across web, transport, exposure, edge, email, runtime, network, active testing and AI-generated code. Every check is bounded and records its evidence.'
        }
      />

      <section className="border-b border-line bg-surface">
        <Container className="grid gap-4 py-8 sm:grid-cols-2 lg:grid-cols-4">
          {featuredProfiles.map((key) => {
            const ids = key === 'full' ? externalIds : modules.data?.profiles?.[key] ?? [];
            return (
              <div key={key} className="surface-card flex gap-3 p-4">
                <CoverageDial all={externalIds.length ? externalIds : ids} included={new Set(ids)} />
                <div>
                  <p className="text-[0.8rem] font-semibold text-ink">{profileMeta[key].name}</p>
                  <p className="mt-0.5 text-[0.78rem] leading-5 text-muted">{profileMeta[key].summary}</p>
                </div>
              </div>
            );
          })}
        </Container>
      </section>

      <section className="py-10 sm:py-12">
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
            <Notice tone="error">Could not load the module catalog. Refresh the page and try again.</Notice>
          ) : (
            <>
            <h2 className="sr-only">All modules</h2>
            <ModuleGrid
              modules={modules.data?.modules ?? []}
              category={category}
              onCategoryChange={setCategory}
            />
            </>
          )}
        </Container>
      </section>

      <section id="how" className="scroll-mt-24 border-y border-line bg-surface-soft/60 py-10 sm:py-12">
        <Container>
          <SectionHeading
            eyebrow="Methodology"
            title="A three-step assessment workflow."
          />
          <div className="grid gap-4 lg:grid-cols-3">
            {steps.map((step) => (
              <article
                key={step.number}
                className="relative overflow-hidden surface-card p-5"
              >
                <span className="pointer-events-none absolute -right-2 -top-5 font-display text-[5.5rem] font-bold tracking-tighter text-brand-500/[0.06]">
                  {step.number}
                </span>
                <span className="relative mt-4 block text-[0.72rem] font-semibold tracking-normal text-brand-600 dark:text-brand-400">
                  Step {step.number}
                </span>
                <h2 className="relative mt-1 font-display text-[0.95rem] font-semibold tracking-normal text-ink">
                  {step.title}
                </h2>
                <p className="relative mt-2 text-[0.8rem] leading-5 text-muted">{step.text}</p>
              </article>
            ))}
          </div>
        </Container>
      </section>

      <section className="py-10 sm:py-12">
        <Container className="grid gap-8 lg:grid-cols-2 lg:items-center lg:gap-12">
          <div>
            <span className="text-[0.75rem] font-semibold tracking-normal text-brand-600 dark:text-brand-400">
              Operating principles
            </span>
            <h2 className="mt-2 font-display text-[1.15rem] font-semibold tracking-normal text-ink sm:text-[1.35rem]">
              Safety controls are part of the platform.
            </h2>
            <p className="mt-3 max-w-lg text-[0.875rem] leading-6 text-muted">
              Exposure is verified without exploitation. Targets outside the approved scope are
              rejected.
            </p>
            <ul className="mt-6 grid gap-3 sm:grid-cols-2">
              {principles.map((principle) => (
                <li key={principle} className="flex items-start gap-2 text-[0.8rem] font-medium text-muted-strong">
                  
                  {principle}
                </li>
              ))}
            </ul>
          </div>
          <div className="surface-card p-5 sm:p-6">
            <div className="flex items-center justify-between border-b border-line pb-4">
              <div>
                <p className="text-[0.72rem] font-semibold tracking-normal text-muted">
                  Finding anatomy
                </p>
                <p className="mt-1 text-[0.875rem] font-semibold text-ink">Consistent evidence fields</p>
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
            <p className="mt-5 rounded bg-surface-soft px-4 py-3 text-[0.8rem] leading-5 text-muted">
              Every report uses the same evidence structure, so a finding can be reviewed
              without guessing what was measured.
            </p>
          </div>
        </Container>
      </section>
    </>
  );
}
