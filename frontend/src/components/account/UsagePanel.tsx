import { cn } from '../../lib/utils';

/**
 * API usage this month: requests against the allowance with a projection
 * at the current daily pace, plus key slots (active vs allowed).
 */
export function UsagePanel({ used, limit, keys, maxKeys }: { used: number; limit: number; keys: number; maxKeys: number }) {
  const now = new Date();
  const daysInMonth = new Date(now.getFullYear(), now.getMonth() + 1, 0).getDate();
  const day = now.getDate();
  const projected = day > 0 ? Math.round((used / day) * daysInMonth) : used;
  const pct = (value: number) => (limit > 0 ? Math.min(100, (value / limit) * 100) : 0);
  const over = limit > 0 && projected > limit;
  const resetIn = daysInMonth - day + 1;

  return (
    <div className="grid gap-6 rounded-md border border-line bg-surface p-5 md:grid-cols-[minmax(0,1fr)_14rem]">
      <div>
        <div className="flex flex-wrap items-baseline justify-between gap-2">
          <p className="text-[0.85rem] font-semibold text-ink">Requests this month</p>
          <p className="text-[0.75rem] text-muted">Resets in {resetIn} {resetIn === 1 ? 'day' : 'days'}</p>
        </div>
        <p className="mt-2 text-[1.6rem] font-semibold leading-none tabular-nums text-ink">
          {used.toLocaleString()}
          <span className="ml-1.5 text-[0.85rem] font-normal text-muted">of {limit.toLocaleString()}</span>
        </p>
        <div className="relative mt-4 h-2.5 rounded-full bg-surface-soft">
          <div
            className="absolute inset-y-0 left-0 rounded-full"
            style={{ width: `${Math.max(used ? 1 : 0, pct(used))}%`, background: over ? 'var(--severity-medium)' : 'var(--brand-500)' }}
          />
          {limit > 0 && projected > used ? (
            <span
              className="absolute -top-1 h-[18px] w-0.5 rounded-full bg-ink/60"
              style={{ left: `calc(${pct(projected)}% - 1px)` }}
              aria-hidden="true"
            />
          ) : null}
        </div>
        <p className={cn('mt-2 text-[0.75rem]', over ? 'text-[var(--severity-medium)]' : 'text-muted')}>
          {used === 0
            ? 'No requests yet this month.'
            : over
              ? `At this pace you will reach about ${projected.toLocaleString()} requests, above your allowance.`
              : `At this pace: about ${projected.toLocaleString()} by month end (marker).`}
        </p>
      </div>

      <div className="border-t border-line pt-4 md:border-l md:border-t-0 md:pl-6 md:pt-0">
        <p className="text-[0.85rem] font-semibold text-ink">Keys</p>
        <p className="mt-1 text-[0.75rem] text-muted">
          {keys} of {maxKeys} in use
        </p>
        <div className="mt-3 flex flex-wrap gap-1.5" aria-hidden="true">
          {Array.from({ length: Math.max(maxKeys, 1) }, (_, i) => (
            <svg key={i} viewBox="0 0 24 24" className="size-6">
              <circle cx="9" cy="12" r="4.5" fill={i < keys ? 'var(--brand-100)' : 'none'} stroke={i < keys ? 'var(--brand-500)' : 'var(--line-strong)'} strokeWidth="1.5" />
              <path d="M13.5 12h7v3M18 12v2" fill="none" stroke={i < keys ? 'var(--brand-500)' : 'var(--line-strong)'} strokeWidth="1.5" strokeLinecap="round" />
            </svg>
          ))}
        </div>
      </div>
    </div>
  );
}
