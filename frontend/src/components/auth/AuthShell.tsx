import type { ReactNode } from 'react';
import { Container } from '../ui/Container';

/**
 * Shared frame for sign-in, registration, password reset and email
 * verification. On large screens a quiet side column says what the step
 * is for; on small screens only the form shows.
 */
export function AuthShell({ aside, children }: { aside?: ReactNode; children: ReactNode }) {
  return (
    <section className="instrument-grid border-b border-line py-10 sm:py-14">
      <Container>
        <div className={aside ? 'mx-auto grid max-w-4xl items-center gap-10 lg:grid-cols-[minmax(0,1fr)_26rem]' : 'mx-auto max-w-md'}>
          {aside ? <div className="hidden lg:block">{aside}</div> : null}
          <div className="w-full rounded-md border border-line bg-surface p-6 shadow-soft sm:p-8">{children}</div>
        </div>
      </Container>
    </section>
  );
}

/** A record of saved reports, drawn: what an account keeps for you. */
export function SavedReportsGraphic() {
  const rows = [
    { host: 'app.example.com', score: 82, when: 'Today', tone: 'var(--status-pass)' },
    { host: 'api.example.com', score: 64, when: 'Yesterday', tone: 'var(--severity-medium)' },
    { host: 'shop.example.com', score: 91, when: '3 days ago', tone: 'var(--status-pass)' },
  ];
  return (
    <div className="surface-card overflow-hidden" aria-hidden="true">
      <div className="flex items-center justify-between border-b border-line px-4 py-2.5 text-[0.72rem] text-muted">
        <span className="font-medium text-muted-strong">Saved reports</span>
        <span>3 targets</span>
      </div>
      <ul className="divide-y divide-line">
        {rows.map((row) => (
          <li key={row.host} className="flex items-center gap-3 px-4 py-3">
            <span
              className="flex size-9 shrink-0 items-center justify-center rounded-full border-2 text-[0.72rem] font-semibold tabular-nums text-ink"
              style={{ borderColor: row.tone }}
            >
              {row.score}
            </span>
            <span className="min-w-0 flex-1">
              <span className="block truncate font-mono text-[0.75rem] text-ink">{row.host}</span>
              <span className="text-[0.7rem] text-muted">{row.when}</span>
            </span>
            <span className="text-[0.7rem] font-semibold text-brand-600 dark:text-brand-400">Re-test</span>
          </li>
        ))}
      </ul>
    </div>
  );
}
