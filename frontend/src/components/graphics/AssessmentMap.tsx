import { useEffect, useRef, useState } from 'react';
import { cn } from '../../lib/utils';

type Outcome = 'pass' | 'critical' | 'high' | 'medium' | 'low';

interface Check {
  module: string;
  short: string;
  evidence: string;
  outcome: Outcome;
}

// A representative run against a fictional host. Mirrors the nine
// non-destructive modules the free + business profiles actually run.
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
const C = 170; // centre
const R = 128; // module ring radius
const HOST_R = 38;
const NODE_R = 15;

function nodePosition(i: number) {
  const angle = (i / checks.length) * Math.PI * 2 - Math.PI / 2;
  return { x: C + R * Math.cos(angle), y: C + R * Math.sin(angle), angle };
}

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
      aria-label="Illustration: VulnCult runs nine non-destructive checks against a host and records evidence for each result."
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

      <svg viewBox="0 0 340 340" className="block w-full" aria-hidden="true">
        <defs>
          <radialGradient id="am-glow" cx="50%" cy="50%" r="50%">
            <stop offset="0%" stopColor="var(--brand-400)" stopOpacity="0.16" />
            <stop offset="100%" stopColor="var(--brand-400)" stopOpacity="0" />
          </radialGradient>
        </defs>

        {/* Layer rings */}
        <circle cx={C} cy={C} r={R + 30} fill="none" stroke="var(--line)" strokeDasharray="2 5" />
        <circle cx={C} cy={C} r={R} fill="none" stroke="var(--line)" />
        <circle cx={C} cy={C} r={R - 52} fill="none" stroke="var(--line)" strokeDasharray="2 5" />
        <circle cx={C} cy={C} r={R + 10} fill="url(#am-glow)" />

        {/* Probe lines */}
        {checks.map((check, i) => {
          const { x, y, angle } = nodePosition(i);
          const x1 = C + HOST_R * Math.cos(angle);
          const y1 = C + HOST_R * Math.sin(angle);
          const x2 = x - NODE_R * Math.cos(angle);
          const y2 = y - NODE_R * Math.sin(angle);
          const len = Math.hypot(x2 - x1, y2 - y1);
          const state = i < current ? 'resolved' : i === current ? 'probing' : 'idle';
          return (
            <line
              key={check.short}
              x1={x1}
              y1={y1}
              x2={x2}
              y2={y2}
              strokeDasharray={len}
              strokeDashoffset={state === 'idle' ? len : 0}
              className={cn('am-probe', `am-probe-${state}`)}
              stroke={state === 'resolved' ? outcomeColor[check.outcome] : 'var(--brand-400)'}
              strokeOpacity={state === 'resolved' ? 0.55 : 1}
            />
          );
        })}

        {/* Host */}
        <circle cx={C} cy={C} r={HOST_R} fill="var(--surface)" stroke="var(--brand-500)" strokeWidth="1.5" />
        <circle cx={C} cy={C} r={HOST_R - 6} fill="none" stroke="var(--brand-200)" strokeDasharray="1 3" className="am-host-ring" />
        <path
          d={`M${C - 12} ${C - 9}h24v18h-24z M${C - 12} ${C - 3}h24 M${C - 8} ${C - 6}h1 M${C - 5} ${C - 6}h1`}
          fill="none"
          stroke="var(--brand-500)"
          strokeWidth="1.5"
          strokeLinecap="round"
          strokeLinejoin="round"
        />

        {/* Module nodes */}
        {checks.map((check, i) => {
          const { x, y } = nodePosition(i);
          const state = i < current ? 'resolved' : i === current ? 'probing' : 'idle';
          const color = state === 'resolved' ? outcomeColor[check.outcome] : state === 'probing' ? 'var(--brand-500)' : 'var(--line-strong)';
          return (
            <g key={check.short}>
              {state === 'probing' ? (
                <circle cx={x} cy={y} r={NODE_R} fill="none" stroke="var(--brand-400)" className="am-pulse" />
              ) : null}
              <circle
                cx={x}
                cy={y}
                r={NODE_R}
                fill={state === 'resolved' ? `color-mix(in srgb, ${color} 14%, var(--surface))` : 'var(--surface)'}
                stroke={color}
                strokeWidth={state === 'idle' ? 1 : 1.5}
                className="am-node"
              />
              {state === 'resolved' ? (
                check.outcome === 'pass' ? (
                  <path
                    d={`M${x - 5} ${y}l3.5 3.5l6.5 -7`}
                    fill="none"
                    stroke={color}
                    strokeWidth="1.75"
                    strokeLinecap="round"
                    strokeLinejoin="round"
                    className="am-mark"
                  />
                ) : (
                  <g className="am-mark" stroke={color} strokeWidth="2" strokeLinecap="round">
                    <path d={`M${x} ${y - 6}v6.5`} />
                    <path d={`M${x} ${y + 5}v0.5`} />
                  </g>
                )
              ) : (
                <text
                  x={x}
                  y={y + 3}
                  textAnchor="middle"
                  className="font-mono"
                  fontSize="7.5"
                  fill={state === 'probing' ? 'var(--brand-500)' : 'var(--muted)'}
                >
                  {check.short}
                </text>
              )}
            </g>
          );
        })}
      </svg>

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
