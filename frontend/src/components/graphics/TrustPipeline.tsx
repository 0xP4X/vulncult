import { cn } from '../../lib/utils';

// The controls every assessment passes through, in order. Two requests
// travel the pipeline: an authorized target reaches a report, an
// out-of-scope one is stopped at the scope gate before any check runs.

const stages = [
  { title: 'Attest', detail: 'You confirm you are authorized to assess the target.' },
  { title: 'Scope check', detail: 'The target must resolve inside the approved scope.' },
  { title: 'Bounded checks', detail: 'Fixed request budget and time limit. No payloads.' },
  { title: 'Evidence', detail: 'Observations recorded with a SHA-256 manifest.' },
  { title: 'Report', detail: 'Findings with confidence and stated limits.' },
];

export function TrustPipeline({ className }: { className?: string }) {
  return (
    <figure className={cn('trust-pipeline surface-card overflow-hidden', className)}>
      <figcaption className="sr-only">
        Every assessment passes five controls in order: attestation, scope check, bounded checks,
        evidence recording and report. A target outside the approved scope is rejected at the scope
        check, before any request is sent.
      </figcaption>

      <ol className="grid gap-px bg-line md:grid-cols-5" aria-hidden="false">
        {stages.map((stage, i) => (
          <li key={stage.title} className="relative bg-surface px-4 py-4 md:py-5">
            <div className="flex items-center gap-2.5">
              <span
                className={cn(
                  'tp-stage flex size-6 shrink-0 items-center justify-center rounded-full border text-[0.7rem] font-semibold',
                  i === 1
                    ? 'border-brand-500 bg-brand-500 text-white dark:text-[var(--navy-900)] dark:bg-brand-400 dark:border-brand-400'
                    : 'border-line-strong bg-surface text-muted-strong',
                )}
              >
                {i + 1}
              </span>
              <span className="text-[0.82rem] font-semibold text-ink">{stage.title}</span>
            </div>
            <p className="mt-2 text-[0.75rem] leading-5 text-muted">{stage.detail}</p>
          </li>
        ))}
      </ol>

      {/* Lanes: only drawn where stages sit side by side */}
      <div className="hidden border-t border-line bg-surface-soft/50 py-2 md:block" aria-hidden="true">
        <Lane label="app.example.com" note="Authorized and in scope" variant="pass" />
        <Lane label="other-site.example" note="Rejected at scope check" variant="reject" />
      </div>
    </figure>
  );
}

function Lane({ label, note, variant }: { label: string; note: string; variant: 'pass' | 'reject' }) {
  const color = variant === 'pass' ? 'var(--status-pass)' : 'var(--severity-critical)';
  // Track sits 0.85rem from the bottom of a 3rem row; labels sit above it.
  const trackY = 'top-[2.15rem]';
  return (
    <div className="relative h-12">
      <span className="absolute left-4 top-1.5 font-mono text-[0.7rem] text-muted-strong">{label}</span>
      <span
        className={cn('tp-note absolute top-1.5 text-[0.7rem] font-semibold', `tp-note-${variant}`)}
        style={{ color, ...(variant === 'pass' ? { right: '1rem' } : { left: 'calc(30% + 1rem)' }) }}
      >
        {note}
      </span>

      {/* track from first to last stage centre; dashed past the gate when rejected */}
      <span className={cn('absolute left-[10%] h-px bg-line-strong', trackY, variant === 'reject' ? 'right-[70%]' : 'right-[10%]')} />
      {variant === 'reject' ? (
        <span className={cn('absolute left-[30%] right-[10%] border-t border-dashed border-line', trackY)} />
      ) : null}

      {[10, 30, 50, 70, 90].map((x, i) => (
        <span
          key={x}
          className={cn(
            'absolute size-2 -translate-x-1/2 -translate-y-1/2 rounded-full border bg-surface',
            trackY,
            variant === 'reject' && i > 1 ? 'border-line' : 'border-line-strong',
          )}
          style={{ left: `${x}%` }}
        />
      ))}

      <span
        className={cn('tp-packet absolute size-3 -translate-x-1/2 -translate-y-1/2 rounded-full', trackY, `tp-packet-${variant}`)}
        style={{ background: color, boxShadow: `0 0 0 4px color-mix(in srgb, ${color} 18%, transparent)` }}
      />
    </div>
  );
}
