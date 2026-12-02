import type { ReactNode } from 'react';
import { cn } from '../../lib/utils';

// Cover drawings for the documentation index. 120×64 canvas. Three roles:
// .dc-line (structure), .dc-accent (the subject), .dc-fill (soft brand fill).
// Hovering the parent card (.group) brightens the accent; see index.css.

const covers: Record<string, ReactNode> = {
  // Layers of the external surface
  'platform-overview': (
    <>
      <path className="dc-line" d="M30 44l30 10 30-10-30-10z" />
      <path className="dc-line" d="M30 34l30 10 30-10-30-10z" />
      <path className="dc-fill dc-accent" d="M30 24l30 10 30-10-30-10z" />
    </>
  ),
  // Evidence record with the observed line and a confidence mark
  'verification-method': (
    <>
      <path className="dc-line" d="M38 8h34l10 10v38H38z" />
      <path className="dc-line" d="M72 8v10h10M44 24h20M44 44h26M44 50h16" />
      <rect className="dc-fill dc-accent" x="42" y="30" width="36" height="7" rx="1.5" />
      <circle className="dc-surface dc-accent" cx="84" cy="50" r="8" />
      <path className="dc-accent" d="M80.5 50l2.5 2.5 4.5-5" />
    </>
  ),
  // 27 modules, grouped by category
  'module-reference': (
    <>
      {Array.from({ length: 27 }, (_, i) => {
        const col = i % 9;
        const row = Math.floor(i / 9);
        // 17 web, 3 transport, 4 exposure, edge, email, runtime
        const group = i < 17 ? 'dc-line' : 'dc-fill dc-accent';
        return (
          <rect key={i} className={group} x={24 + col * 8.5} y={16 + row * 11} width="6" height="8" rx="1.5" />
        );
      })}
    </>
  ),
  // Request -> response
  'api-reference': (
    <>
      <rect className="dc-line" x="14" y="18" width="34" height="28" rx="3" />
      <path className="dc-line" d="M22 26l-3 6 3 6M40 26l3 6-3 6" />
      <rect className="dc-fill dc-accent" x="72" y="18" width="34" height="28" rx="3" />
      <path className="dc-accent" d="M78 27h20M78 32h14M78 37h17" />
      <path className="dc-accent dc-move" d="M52 32h16M64 28l4 4-4 4" />
    </>
  ),
  // Scoped API key
  'api-access': (
    <>
      <circle className="dc-fill dc-accent" cx="42" cy="32" r="12" />
      <circle className="dc-surface dc-accent" cx="42" cy="32" r="4" />
      <path className="dc-accent" d="M54 32h34v8M78 32v6" />
      <rect className="dc-line" x="20" y="12" width="80" height="40" rx="4" strokeDasharray="3 3" />
    </>
  ),
  // Model and scanner joined by one-way evidence
  'ai-and-mcp': (
    <>
      <rect className="dc-line" x="14" y="20" width="30" height="24" rx="12" />
      <path className="dc-line" d="M23 32h12" />
      <rect className="dc-fill dc-accent" x="76" y="16" width="30" height="32" rx="3" />
      <path className="dc-accent" d="M82 24h18M82 30h12M82 36h15" />
      <path className="dc-line" d="M48 32h24" strokeDasharray="2 4" />
      <circle className="dc-dot dc-move" cx="66" cy="32" r="2" />
      <circle className="dc-dot dc-move" cx="58" cy="32" r="2" />
    </>
  ),
  // Authorized boundary
  // Linked ledger entries ending in a signed seal
  'verify-proof': (
    <>
      <rect className="dc-line" x="14" y="24" width="18" height="16" rx="2" />
      <rect className="dc-line" x="42" y="24" width="18" height="16" rx="2" />
      <path className="dc-line" d="M32 32h10M60 32h10" />
      <circle className="dc-fill dc-accent" cx="86" cy="32" r="14" />
      <path className="dc-accent" d="M80 32l4 4 8-8" />
    </>
  ),
  'responsible-use': (
    <>
      <rect className="dc-line" x="22" y="8" width="76" height="48" rx="4" strokeDasharray="3 3" />
      <path className="dc-fill dc-accent" d="M60 14l16 6v10c0 10-7 16-16 20-9-4-16-10-16-20V20z" />
      <path className="dc-accent" d="M54 32l4 4 8-8" />
    </>
  ),
  // Terminal
  'cli-reference': (
    <>
      <rect className="dc-line" x="20" y="10" width="80" height="44" rx="4" />
      <path className="dc-line" d="M20 18h80" />
      <path className="dc-accent" d="M28 27l5 4-5 4" />
      <path className="dc-line" d="M38 35h26M28 44h40" />
      <rect className="dc-fill dc-accent dc-blink" x="67" y="30" width="5" height="7" rx="0.5" />
    </>
  ),
  // Tokens: swatches and type
  'design-system': (
    <>
      {[0, 1, 2, 3].map((i) => (
        <rect key={i} className={i === 1 ? 'dc-fill dc-accent' : 'dc-line'} x={22 + i * 14} y="36" width="10" height="16" rx="2" />
      ))}
      <path className="dc-accent" d="M80 50l8-24 8 24M83 43h10" />
      <path className="dc-line" d="M22 18h46M22 25h32" />
    </>
  ),
  // Reference shelf
  'security-resources': (
    <>
      <rect className="dc-line" x="34" y="14" width="10" height="38" rx="1.5" />
      <rect className="dc-fill dc-accent" x="46" y="10" width="12" height="42" rx="1.5" />
      <rect className="dc-line" x="60" y="18" width="10" height="34" rx="1.5" />
      <path className="dc-line" d="M74 20l9-2 7 34-9 2z" />
      <path className="dc-line" d="M28 52h66" />
    </>
  ),
};

const fallback = (
  <>
    <path className="dc-line" d="M42 8h28l10 10v38H42z" />
    <path className="dc-accent" d="M48 28h24M48 34h18M48 40h22" />
  </>
);

export function DocCover({ slug, className }: { slug: string; className?: string }) {
  return (
    <svg
      viewBox="0 0 120 64"
      fill="none"
      strokeWidth="1.5"
      strokeLinecap="round"
      strokeLinejoin="round"
      className={cn('doc-cover block', className)}
      aria-hidden="true"
    >
      {covers[slug] ?? fallback}
    </svg>
  );
}
