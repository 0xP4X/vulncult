import type { ReactNode, SVGProps } from 'react';

// Small line illustrations for empty states. 96×72 canvas, 1.5px strokes,
// one soft brand fill per drawing so they read as a family with Glyphs.

export type EmptyArtName =
  | 'report'
  | 'clear'
  | 'asset'
  | 'exception'
  | 'schedule'
  | 'team'
  | 'key'
  | 'receipt'
  | 'audit'
  | 'search'
  | 'organization';

const L = { stroke: 'var(--line-strong)' };
const A = { stroke: 'var(--brand-500)' };
const F = { fill: 'var(--brand-100)' };
const S = { fill: 'var(--surface)' };

const art: Record<EmptyArtName, ReactNode> = {
  report: (
    <>
      <path {...L} d="M30 10h28l10 10v42H30z" />
      <path {...L} d="M58 10v10h10M37 28h16M37 48h22M37 54h14" />
      <rect {...A} {...F} x="35" y="33" width="26" height="8" rx="2" />
      <circle {...A} {...S} cx="70" cy="54" r="9" />
      <path {...A} d="M66 54h8M70 50v8" />
    </>
  ),
  clear: (
    <>
      <path {...A} {...F} d="M48 8l20 8v15c0 14-9 24-20 29-11-5-20-15-20-29V16z" />
      <path {...A} d="M39 34l6 6 12-12" />
      <path {...L} d="M14 60h68" strokeDasharray="2 4" />
    </>
  ),
  asset: (
    <>
      <circle {...L} cx="48" cy="36" r="26" strokeDasharray="2 5" />
      <circle {...A} {...F} cx="48" cy="36" r="10" />
      <path {...A} d="M40 36h16M48 28c3 3 4 5 4 8s-1 5-4 8c-3-3-4-5-4-8s1-5 4-8z" />
      <circle {...L} {...S} cx="22" cy="36" r="4" />
      <circle {...L} {...S} cx="74" cy="36" r="4" />
      <circle {...L} {...S} cx="48" cy="10" r="4" />
    </>
  ),
  exception: (
    <>
      <rect {...L} x="22" y="14" width="40" height="48" rx="3" />
      <path {...L} d="M30 26h24M30 33h18M30 40h22" />
      <circle {...A} {...F} cx="64" cy="50" r="13" />
      <path {...A} d="M58 50l4 4 8-8" />
    </>
  ),
  schedule: (
    <>
      <rect {...L} x="18" y="14" width="46" height="44" rx="3" />
      <path {...L} d="M18 24h46M28 9v9M54 9v9" />
      <path {...L} d="M26 32h6M36 32h6M46 32h6M26 40h6M36 40h6" />
      <circle {...A} {...F} cx="66" cy="50" r="13" />
      <path {...A} d="M66 43v7l5 3" />
    </>
  ),
  team: (
    <>
      <circle {...L} {...S} cx="34" cy="26" r="9" />
      <path {...L} d="M18 58c0-10 7-17 16-17s16 7 16 17" />
      <circle {...A} {...F} cx="60" cy="24" r="10" />
      <path {...A} d="M42 58c0-11 8-19 18-19s18 8 18 19" />
    </>
  ),
  key: (
    <>
      <circle {...A} {...F} cx="34" cy="36" r="14" />
      <circle {...A} {...S} cx="34" cy="36" r="5" />
      <path {...A} d="M48 36h30v9M68 36v7" />
      <rect {...L} x="12" y="12" width="72" height="48" rx="4" strokeDasharray="3 4" />
    </>
  ),
  receipt: (
    <>
      <path {...L} d="M28 8h40v56l-6-4-7 4-7-4-7 4-7-4-6 4z" />
      <path {...L} d="M35 20h26M35 27h18M35 34h22" />
      <rect {...A} {...F} x="34" y="42" width="28" height="8" rx="2" />
    </>
  ),
  audit: (
    <>
      <path {...L} d="M26 12h40v48H26z" />
      {[22, 32, 42].map((y) => (
        <g key={y}>
          <circle {...A} {...F} cx="34" cy={y} r="3" />
          <path {...L} d={`M41 ${y}h18`} />
        </g>
      ))}
      <path {...L} d="M34 25v4M34 35v4" />
      <path {...L} d="M34 52h24" strokeDasharray="2 3" />
    </>
  ),
  search: (
    <>
      <rect {...L} x="16" y="14" width="44" height="44" rx="3" />
      <path {...L} d="M24 26h28M24 34h20M24 42h24" />
      <circle {...A} {...F} cx="62" cy="44" r="11" />
      <path {...A} d="M70 52l8 8" strokeWidth="2.5" />
    </>
  ),
  organization: (
    <>
      <rect {...L} x="18" y="22" width="26" height="40" rx="2" />
      <rect {...A} {...F} x="48" y="12" width="30" height="50" rx="2" />
      <path {...L} d="M25 30h4M33 30h4M25 38h4M33 38h4M25 46h4M33 46h4" />
      <path {...A} d="M55 22h4M67 22h4M55 30h4M67 30h4M55 38h4M67 38h4M60 62v-10h6v10" />
    </>
  ),
};

export function EmptyArt({ name, ...props }: { name: EmptyArtName } & SVGProps<SVGSVGElement>) {
  return (
    <svg
      viewBox="0 0 96 72"
      fill="none"
      strokeWidth="1.5"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
      {...props}
    >
      {art[name]}
    </svg>
  );
}

/** Default illustration for an account route. */
export function artForPath(pathname: string): EmptyArtName {
  const map: [string, EmptyArtName][] = [
    ['/account/reports', 'report'],
    ['/account/findings', 'clear'],
    ['/account/assets', 'asset'],
    ['/account/exceptions', 'exception'],
    ['/account/schedules', 'schedule'],
    ['/account/team', 'team'],
    ['/account/organization', 'organization'],
    ['/account/api', 'key'],
    ['/account/billing', 'receipt'],
    ['/account/audit', 'audit'],
  ];
  return map.find(([prefix]) => pathname.startsWith(prefix))?.[1] ?? 'report';
}
