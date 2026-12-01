import type { SVGProps } from 'react';

// Small line illustrations drawn in the brand palette. 40×40 grid,
// 1.5px strokes, one accent fill per glyph so they read as a set.
type GlyphProps = SVGProps<SVGSVGElement>;

const base = {
  viewBox: '0 0 40 40',
  fill: 'none',
  strokeWidth: 1.5,
  strokeLinecap: 'round' as const,
  strokeLinejoin: 'round' as const,
  'aria-hidden': true,
};

/** Scope enforced: a target inside an authorised boundary. */
export function ScopeGlyph(props: GlyphProps) {
  return (
    <svg {...base} {...props}>
      <rect x="4" y="4" width="32" height="32" rx="3" stroke="var(--line-strong)" strokeDasharray="3 3" />
      <rect x="11" y="11" width="18" height="18" rx="2" fill="var(--brand-100)" stroke="var(--brand-500)" />
      <circle cx="20" cy="20" r="4" stroke="var(--brand-500)" />
      <path d="M20 13v3M20 24v3M13 20h3M24 20h3" stroke="var(--brand-500)" />
    </svg>
  );
}

/** Evidence documented: a record with an observed line highlighted. */
export function EvidenceGlyph(props: GlyphProps) {
  return (
    <svg {...base} {...props}>
      <path d="M9 5h16l6 6v24H9z" stroke="var(--line-strong)" />
      <path d="M25 5v6h6" stroke="var(--line-strong)" />
      <path d="M13 15h10M13 26h12M13 30h7" stroke="var(--line-strong)" />
      <rect x="11" y="18.5" width="18" height="4" rx="1" fill="var(--brand-100)" stroke="var(--brand-500)" />
      <circle cx="31" cy="31" r="5" fill="var(--surface)" stroke="var(--brand-500)" />
      <path d="M29 31l1.5 1.5L33.2 29.6" stroke="var(--brand-500)" />
    </svg>
  );
}

/** Bounded execution: a time window with a fixed end. */
export function BoundedGlyph(props: GlyphProps) {
  return (
    <svg {...base} {...props}>
      <path d="M5 30h30" stroke="var(--line-strong)" />
      <path d="M8 27v6M32 27v6" stroke="var(--brand-500)" />
      <rect x="8" y="22" width="16" height="4" rx="1" fill="var(--brand-100)" stroke="var(--brand-500)" />
      <circle cx="20" cy="12" r="7" stroke="var(--line-strong)" />
      <path d="M20 8v4l3 2" stroke="var(--brand-500)" />
    </svg>
  );
}

/** Non-destructive: read-only, the target is observed, never written. */
export function ReadOnlyGlyph(props: GlyphProps) {
  return (
    <svg {...base} {...props}>
      <path d="M20 4l13 5v9c0 8-5.5 14-13 17C12.5 32 7 26 7 18V9z" fill="var(--brand-100)" stroke="var(--brand-500)" />
      <path d="M12 19c2.2-3.3 4.9-5 8-5s5.8 1.7 8 5c-2.2 3.3-4.9 5-8 5s-5.8-1.7-8-5z" fill="var(--surface)" stroke="var(--brand-500)" />
      <circle cx="20" cy="19" r="2" fill="var(--brand-500)" stroke="none" />
    </svg>
  );
}

/** Static echo of the assessment ring, used as a quiet backdrop on dark bands. */
export function RingMotif(props: GlyphProps) {
  const nodes = Array.from({ length: 9 }, (_, i) => {
    const a = (i / 9) * Math.PI * 2 - Math.PI / 2;
    return { x: 160 + 110 * Math.cos(a), y: 160 + 110 * Math.sin(a) };
  });
  return (
    <svg viewBox="0 0 320 320" fill="none" aria-hidden="true" {...props}>
      <circle cx="160" cy="160" r="140" stroke="currentColor" strokeDasharray="2 6" />
      <circle cx="160" cy="160" r="110" stroke="currentColor" />
      <circle cx="160" cy="160" r="60" stroke="currentColor" strokeDasharray="2 6" />
      <circle cx="160" cy="160" r="30" stroke="currentColor" />
      {nodes.map((n, i) => (
        <g key={i}>
          <line x1="160" y1="160" x2={n.x} y2={n.y} stroke="currentColor" strokeOpacity="0.5" />
          <circle cx={n.x} cy={n.y} r="10" fill="var(--navy-900)" stroke="currentColor" />
        </g>
      ))}
    </svg>
  );
}

/** Privacy by default: a consent switch that starts off. */
export function PrivacyGlyph(props: GlyphProps) {
  return (
    <svg {...base} {...props}>
      <rect x="6" y="9" width="28" height="22" rx="3" stroke="var(--line-strong)" />
      <path d="M11 15h10M11 19h7" stroke="var(--line-strong)" />
      <rect x="11" y="23" width="14" height="6" rx="3" fill="var(--brand-100)" stroke="var(--brand-500)" />
      <circle cx="14" cy="26" r="2" fill="var(--brand-500)" stroke="none" />
    </svg>
  );
}
