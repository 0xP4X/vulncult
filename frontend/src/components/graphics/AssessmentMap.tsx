import { useEffect, useRef, useState } from 'react';
import { cn } from '../../lib/utils';
import { ModuleRing } from './ModuleRing';

type Outcome = 'pass' | 'critical' | 'high' | 'medium' | 'low';

interface Check {
  module: string;
  short: string;
  evidence: string;
  outcome: Outcome;
}

// A representative run against a fictional host, showing nine of the
// 27 non-destructive modules so the ring stays legible.
const checks: Check[] = [
  { module: 'Security headers', short: 'HDR', evidence: 'content-security-policy: not set', outcome: 'medium' },
  { module: 'Cookies', short: 'CKE', evidence: 'session: Secure; HttpOnly; SameSite=Lax', outcome: 'pass' },
  { module: 'CORS', short: 'CORS', evidence: 'origin not reflected', outcome: 'pass' },
  { module: 'HTTP methods', short: 'MTH', evidence: 'TRACE → 405', outcome: 'pass' },
  { module: 'Server disclosure', short: 'SRV', evidence: 'server: nginx/1.18.0', outcome: 'low' },
  { module: 'Directory listing', short: 'DIR', evidence: '/assets/ → 403', outcome: 'pass' },
  { module: 'TLS', short: 'TLS', evidence: 'TLS 1.0 accepted', outcome: 'high' },
  { module: 'Sensitive files', short: 'FILE', evidence: '/.git/HEAD → 404', outcome: 'pass' },
  { module: 'PHP runtime', short: 'PHP', evidence: 'x-powered-by: absent', outcome: 'pass' },
];

const outcomeColor: Record<Outcome, string> = {
  pass: 'var(--status-pass)',
  critical: 'var(--severity-critical)',
  high: 'var(--severity-high)',
  medium: 'var(--severity-medium)',
  low: 'var(--severity-low)',
};

const outcomeLabel: Record<Outcome, string> = {
  pass: 'Passed',
  critical: 'Critical',
  high: 'High',
  medium: 'Medium',
  low: 'Low',
};

const STEP_MS = 1150;
const HOLD_STEPS = 4; // pause on the finished map before restarting

function usePrefersReducedMotion() {
  const [reduced, setReduced] = useState(
    () => typeof window !== 'undefined' && window.matchMedia('(prefers-reduced-motion: reduce)').matches,
  );
  useEffect(() => {
    const mq = window.matchMedia('(prefers-reduced-motion: reduce)');
    const onChange = () => setReduced(mq.matches);
    mq.addEventListener('change', onChange);
    return () => mq.removeEventListener('change', onChange);
  }, []);
  return reduced;
}

export function AssessmentMap({ className }: { className?: string }) {
  const reduced = usePrefersReducedMotion();
  const rootRef = useRef<HTMLDivElement>(null);
  const [visible, setVisible] = useState(false);
  // step = index of the module currently being probed; >= checks.length means done.
  const [step, setStep] = useState(0);

  useEffect(() => {
    const el = rootRef.current;
    if (!el || typeof IntersectionObserver === 'undefined') {
      setVisible(true);
      return;
    }
    const io = new IntersectionObserver(([entry]) => setVisible(entry.isIntersecting), { threshold: 0.2 });
    io.observe(el);
    return () => io.disconnect();
  }, []);

  useEffect(() => {
    if (reduced || !visible) return;
    const id = window.setInterval(() => {
      if (document.hidden) return;
      setStep((s) => (s >= checks.length + HOLD_STEPS ? 0 : s + 1));
    }, STEP_MS);
    return () => window.clearInterval(id);
  }, [reduced, visible]);

  const current = reduced ? checks.length : step;
  const done = current >= checks.length;
  const resolved = checks.slice(0, Math.min(current, checks.length));
  const findings = resolved.filter((c) => c.outcome !== 'pass').length;
  const severityRank: Record<Outcome, number> = { critical: 0, high: 1, medium: 2, low: 3, pass: 4 };
  const indexed = resolved.map((c, i) => ({ ...c, i }));
  // While running, show the newest results; once complete, lead with findings by severity.
  const ledger = (done
    ? indexed.sort((a, b) => severityRank[a.outcome] - severityRank[b.outcome])
    : indexed.reverse()
  ).slice(0, 3);

  return (
    <div
      ref={rootRef}
      className={cn('assessment-map surface-card overflow-hidden', className)}
      role="img"
      aria-label="Illustration: VulnCult runs non-destructive checks against a host and records evidence for each result."
    >
      <div className="flex items-center justify-between gap-3 border-b border-line px-4 py-2.5">
        <span className="font-mono text-[0.75rem] text-muted-strong">app.example.com</span>
        <span className="flex items-center gap-1.5 text-[0.72rem] text-muted" aria-hidden="true">
          <span
            className={cn('am-status-dot inline-block size-1.5 rounded-full', done ? 'bg-[var(--status-pass)]' : 'bg-brand-400 am-blink')}
          />
          {done ? 'Assessment complete' : `Checking ${checks[current].module.toLowerCase()}`}
        </span>
      </div>

      <ModuleRing
        nodes={checks.map((check, i) => ({
          key: check.short,
          short: check.short,
          state: i < current ? 'done' : i === current ? 'probing' : 'idle',
          color: outcomeColor[check.outcome],
          mark: check.outcome === 'pass' ? 'check' : 'alert',
        }))}
      />

      <div className="border-t border-line bg-surface-soft/50 px-4 py-3">
        <div className="mb-2 flex items-baseline justify-between text-[0.72rem] text-muted">
          <span>Evidence</span>
          <span aria-hidden="true">
            {findings} {findings === 1 ? 'finding' : 'findings'}, {resolved.length - findings} passed
          </span>
        </div>
        <ul className="min-h-[8.25rem] divide-y divide-line" aria-hidden="true">
          {ledger.map((c) => (
            <li key={c.i} className="am-ledger-row flex gap-2.5 py-1.5 first:pt-0">
              <span
                className="mt-[0.4rem] size-1.5 shrink-0 rounded-full"
                style={{ background: outcomeColor[c.outcome] }}
              />
              <span className="min-w-0 flex-1">
                <span className="flex items-baseline justify-between gap-2 text-[0.74rem]">
                  <span className="truncate text-muted-strong">{c.module}</span>
                  <span className="shrink-0 text-[0.68rem] font-semibold" style={{ color: outcomeColor[c.outcome] }}>
                    {outcomeLabel[c.outcome]}
                  </span>
                </span>
                <span className="block truncate font-mono text-[0.68rem] text-muted">{c.evidence}</span>
              </span>
            </li>
          ))}
        </ul>
      </div>
    </div>
  );
}
