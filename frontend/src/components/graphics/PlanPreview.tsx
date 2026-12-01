import type { ReactNode } from 'react';
import { cn } from '../../lib/utils';

// Miniature report drawings for the pricing cards. Each one shows what that
// plan's report actually exposes: a locked preview, the full evidence set,
// or many reports across targets.

type Variant = 'free' | 'business' | 'enterprise';

const sev = {
  high: 'var(--severity-high)',
  medium: 'var(--severity-medium)',
  low: 'var(--severity-low)',
  pass: 'var(--status-pass)',
};

const rows: { color: string; w: number; ev: number }[] = [
  { color: sev.high, w: 74, ev: 112 },
  { color: sev.medium, w: 96, ev: 88 },
  { color: sev.medium, w: 60, ev: 124 },
  { color: sev.low, w: 84, ev: 70 },
  { color: sev.pass, w: 66, ev: 96 },
];

function Sheet({ x, y, w, h, children }: { x: number; y: number; w: number; h: number; children?: ReactNode }) {
  return (
    <g transform={`translate(${x} ${y})`}>
      <rect width={w} height={h} rx="4" fill="var(--surface)" stroke="var(--line-strong)" strokeOpacity="0.7" />
      <rect x="10" y="9" width="46" height="5" rx="2.5" fill="var(--brand-500)" fillOpacity="0.75" />
      <rect x={w - 38} y="9" width="28" height="5" rx="2.5" fill="var(--line)" />
      <path d={`M0 22H${w}`} stroke="var(--line)" />
      {children}
    </g>
  );
}

function ReportRows({ count, evidence, animate }: { count: number; evidence: boolean; animate?: boolean }) {
  const step = evidence ? 17 : 13;
  return (
    <>
      {rows.slice(0, count).map((r, i) => (
        <g key={i} transform={`translate(10 ${31 + i * step})`}>
          <g
            className={animate ? 'pp-row' : undefined}
            style={animate ? { animationDelay: `${180 + i * 140}ms` } : undefined}
          >
            <circle cx="3" cy="3" r="3" fill={r.color} />
            <rect x="11" y="0.5" width={r.w} height="5" rx="2.5" fill="var(--line-strong)" fillOpacity="0.55" />
            {evidence ? (
              <rect x="11" y="9" width={r.ev} height="3.5" rx="1.75" fill="var(--brand-300)" fillOpacity="0.45" />
            ) : null}
          </g>
        </g>
      ))}
    </>
  );
}

export function PlanPreview({ variant, className }: { variant: Variant; className?: string }) {
  return (
    <svg
      viewBox="0 0 260 124"
      className={cn('plan-preview block w-full', className)}
      aria-hidden="true"
    >
      {variant === 'free' ? (
        <Sheet x={40} y={8} w={180} h={112}>
          <ReportRows count={1} evidence={false} />
          {/* locked remainder */}
          <g>
            {[0, 1, 2, 3].map((i) => (
              <rect key={i} x="10" y={46 + i * 13} width={[120, 96, 132, 84][i]} height="5" rx="2.5" fill="var(--line)" />
            ))}
            <rect x="1" y="40" width="178" height="71" fill="var(--surface)" fillOpacity="0.55" />
            <g transform="translate(90 72)">
              <circle r="13" fill="var(--surface)" stroke="var(--line-strong)" />
              <rect x="-5.5" y="-2" width="11" height="8.5" rx="1.5" fill="none" stroke="var(--muted)" strokeWidth="1.4" />
              <path d="M-3.2 -2v-2.6a3.2 3.2 0 0 1 6.4 0V-2" fill="none" stroke="var(--muted)" strokeWidth="1.4" />
            </g>
          </g>
        </Sheet>
      ) : null}

      {variant === 'business' ? (
        <Sheet x={40} y={8} w={180} h={112}>
          {/* severity distribution bar */}
          <g transform="translate(130 28)">
            <rect width="40" height="4" rx="2" fill="var(--line)" />
            <rect width="9" height="4" rx="2" fill={sev.high} />
            <rect x="9" width="14" height="4" fill={sev.medium} />
            <rect x="23" width="7" height="4" fill={sev.low} />
          </g>
          <ReportRows count={5} evidence animate />
        </Sheet>
      ) : null}

      {variant === 'enterprise' ? (
        <>
          <Sheet x={72} y={4} w={160} h={96} />
          <Sheet x={56} y={14} w={160} h={98} />
          <Sheet x={40} y={24} w={160} h={96}>
            <ReportRows count={3} evidence />
          </Sheet>
        </>
      ) : null}
    </svg>
  );
}

/** Inline tick / dash marks for feature lists and the comparison table. */
export function IncludedMark({ included, className }: { included: boolean; className?: string }) {
  return included ? (
    <svg viewBox="0 0 16 16" className={cn('size-4 shrink-0', className)} aria-hidden="true">
      <circle cx="8" cy="8" r="7" fill="var(--brand-100)" />
      <path d="M5 8.2l2 2 4-4.4" fill="none" stroke="var(--brand-600)" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" className="dark:stroke-[var(--brand-300)]" />
    </svg>
  ) : (
    <svg viewBox="0 0 16 16" className={cn('size-4 shrink-0', className)} aria-hidden="true">
      <path d="M5 8h6" stroke="var(--line-strong)" strokeWidth="1.5" strokeLinecap="round" />
    </svg>
  );
}
