import { Link } from 'react-router-dom';
import { Container } from '../components/ui/Container';
import { ButtonLink } from '../components/ui/Button';
import { TrustPipeline } from '../components/graphics/TrustPipeline';
import { IncludedMark } from '../components/graphics/PlanPreview';
import { BoundedGlyph, EvidenceGlyph, PrivacyGlyph, ScopeGlyph } from '../components/graphics/Glyphs';

const controls = [
  {
    title: 'Authorization before execution',
    Glyph: ScopeGlyph,
    copy: 'Every assessment requires an explicit authorization attestation and a target inside the approved scope. Out-of-scope targets are rejected before checks run.',
  },
  {
    title: 'Bounded, observational checks',
    Glyph: BoundedGlyph,
    copy: 'Checks inspect configuration and version evidence without exploiting the target, modifying data, or sending weaponized payloads.',
  },
  {
    title: 'Privacy by default',
    Glyph: PrivacyGlyph,
    copy: 'Traffic analytics is optional and off until you consent. When enabled, it uses a salted first-party identifier and never stores raw IP addresses.',
  },
  {
    title: 'Reviewable evidence',
    Glyph: EvidenceGlyph,
    copy: 'Reports include check identifiers, observations, confidence, and deterministic orchestration digests so findings can be reproduced and reviewed.',
  },
];

const commitments = [
  'Authorized, bounded testing only.',
  'Evidence you can review and reproduce.',
  'No target modification; active checks are opt-in and never change or extract data.',
  'No sale of personal data or advertising trackers.',
  'Clear reporting on coverage and limitations.',
];

export function TrustPage() {
  return (
    <>
      <section className="border-b border-line bg-surface">
        <Container className="py-12 sm:py-14 lg:py-16">
          <p className="text-[0.75rem] font-semibold text-muted">Trust center</p>
          <h1 className="mt-3 max-w-3xl text-balance font-display text-[2.15rem] font-bold leading-[1.1] tracking-[-0.035em] text-ink sm:text-[2.5rem]">
            Security you can verify.
          </h1>
          <p className="mt-4 max-w-2xl text-[0.95rem] leading-7 text-muted">
            Every assessment is authorized, bounded, and documented. This page explains the
            controls behind the service, the evidence you receive, and where automation stops.
          </p>
          <div className="mt-7 flex flex-wrap gap-3">
            <ButtonLink to="/legal/security" size="sm">
              Security controls
              
            </ButtonLink>
            <ButtonLink to="/legal/disclosure" variant="secondary" size="sm">
              Report a vulnerability
            </ButtonLink>
          </div>

          <TrustPipeline className="mt-10" />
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
                <control.Glyph className="size-10" />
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
                
              </Link>
            </div>

            <div className="rounded-md border border-line bg-surface p-6 sm:p-7">
              <h2 className="font-display text-lg font-bold tracking-tight text-ink">
                Our commitments
              </h2>
              <ul className="mt-4 space-y-3">
                {commitments.map((item) => (
                  <li key={item} className="flex gap-2.5 text-[0.83rem] leading-6 text-muted">
                    <IncludedMark included className="mt-1" />
                    <span>{item}</span>
                  </li>
                ))}
              </ul>
              <p className="mt-4 flex items-center gap-2 text-[0.78rem] font-medium text-emerald-700 dark:text-emerald-400">
                
                A clean report is a baseline, not proof of security.
              </p>
            </div>
          </div>
        </Container>
      </section>
    </>
  );
}
