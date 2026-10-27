import { Link } from 'react-router-dom';
import {
  ArrowRight,
  Check,
  FileText,
  Fingerprint,
  Lock,
  Robot,
  ShieldCheck,
} from '@phosphor-icons/react';
import { Container } from '../components/ui/Container';
import { ButtonLink } from '../components/ui/Button';

const controls = [
  {
    title: 'Authorization before execution',
    copy: 'Every assessment requires an explicit authorization attestation and a target inside the approved scope. Out-of-scope targets are rejected before checks run.',
    icon: ShieldCheck,
  },
  {
    title: 'Bounded, observational checks',
    copy: 'Checks inspect configuration and version evidence without exploiting the target, modifying data, or sending weaponized payloads.',
    icon: Lock,
  },
  {
    title: 'Privacy by default',
    copy: 'Traffic analytics is optional and off until you consent. When enabled, it uses a salted first-party identifier and never stores raw IP addresses.',
    icon: Fingerprint,
  },
  {
    title: 'Reviewable evidence',
    copy: 'Reports include check identifiers, observations, confidence, and deterministic orchestration digests so findings can be reproduced and reviewed.',
    icon: FileText,
  },
];

const commitments = [
  'Authorized, bounded testing only.',
  'Evidence you can review and reproduce.',
  'No exploitation or target modification.',
  'No sale of personal data or advertising trackers.',
  'Clear reporting on coverage and limitations.',
];

export function TrustPage() {
  return (
    <>
      <section className="border-b border-line bg-surface">
        <Container className="py-12 sm:py-14 lg:py-16">
          <span className="inline-flex items-center gap-2 rounded border border-line bg-surface-soft px-3.5 py-1.5 text-[0.7rem] font-semibold tracking-[0.04em] text-muted-strong">
            <ShieldCheck className="h-3.5 w-3.5 text-brand-500" aria-hidden="true" />
            Trust center
          </span>
          <h1 className="mt-5 max-w-3xl text-balance font-display text-[2.15rem] font-bold leading-[1.1] tracking-[-0.035em] text-ink sm:text-[2.5rem]">
            Security you can verify.
          </h1>
          <p className="mt-4 max-w-2xl text-[0.95rem] leading-7 text-muted">
            Every assessment is authorized, bounded, and documented. This page explains the
            controls behind the service, the evidence you receive, and where automation stops.
          </p>
          <div className="mt-7 flex flex-wrap gap-3">
            <ButtonLink to="/legal/security" size="sm">
              Security controls
              <ArrowRight className="h-4 w-4" aria-hidden="true" />
            </ButtonLink>
            <ButtonLink to="/legal/disclosure" variant="secondary" size="sm">
              Report a vulnerability
            </ButtonLink>
          </div>
        </Container>
      </section>

      <section className="py-14 sm:py-16">
        <Container>
          <div className="grid gap-4 sm:grid-cols-2">
            {controls.map((control) => (
              <div
                key={control.title}
                className="rounded-md border border-line bg-surface p-5 shadow-soft"
              >
                <span className="flex h-10 w-10 items-center justify-center rounded bg-brand-50 text-brand-600 dark:bg-white/5 dark:text-brand-300">
                  <control.icon className="h-5 w-5" aria-hidden="true" />
                </span>
                <h2 className="mt-4 font-display text-[1rem] font-bold tracking-tight text-ink">
                  {control.title}
                </h2>
                <p className="mt-2 text-[0.82rem] leading-6 text-muted">{control.copy}</p>
              </div>
            ))}
          </div>

          <div className="mt-12 grid gap-6 lg:grid-cols-2">
            <div className="rounded-md border border-line bg-surface p-6 sm:p-7">
              <div className="flex items-center gap-2">
                <Robot className="h-5 w-5 text-brand-500" aria-hidden="true" />
                <h2 className="font-display text-lg font-bold tracking-tight text-ink">
                  How we use automation
                </h2>
              </div>
              <p className="mt-3 text-[0.85rem] leading-7 text-muted">
                Orchestration is deterministic and evidence-grounded: it ranks observed findings,
                exposes coverage gaps, and records digests. It does not invent findings, rewrite
                evidence, or run untrusted model output against targets. No external model
                provider is required for the service to work.
              </p>
              <Link
                to="/legal/ai-policy"
                className="mt-4 inline-flex items-center gap-1.5 text-[0.8rem] font-bold text-brand-600 dark:text-brand-400"
              >
                Read the AI and Orchestration Policy
                <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
              </Link>
            </div>

            <div className="rounded-md border border-line bg-surface p-6 sm:p-7">
              <h2 className="font-display text-lg font-bold tracking-tight text-ink">
                Our commitments
              </h2>
              <ul className="mt-4 space-y-3">
                {commitments.map((item) => (
                  <li key={item} className="flex gap-2.5 text-[0.83rem] leading-6 text-muted">
                    <Check
                      className="mt-0.5 h-4 w-4 shrink-0 text-emerald-500"
                      weight="bold"
                      aria-hidden="true"
                    />
                    <span>{item}</span>
                  </li>
                ))}
              </ul>
              <p className="mt-4 flex items-center gap-2 text-[0.78rem] font-medium text-emerald-700 dark:text-emerald-400">
                <Check className="h-4 w-4" weight="bold" aria-hidden="true" />
                A clean report is a baseline, not proof of security.
              </p>
            </div>
          </div>
        </Container>
      </section>
    </>
  );
}
