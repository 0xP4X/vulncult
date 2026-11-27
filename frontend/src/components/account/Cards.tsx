import { useState } from 'react';
import type { ReactNode } from 'react';
import { Link } from 'react-router-dom';
import { cn } from '../../lib/utils';
import { DashboardIcon, type DashboardIconName } from './DashboardIcon';

/* ------------------------------------------------------------------ */
/* Page header                                                         */
/* ------------------------------------------------------------------ */

export function PageHeader({
  title,
  description,
  actions,
  eyebrow,
}: {
  title: string;
  description?: string;
  actions?: ReactNode;
  eyebrow?: string;
}) {
  return (
    <div className="flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between">
      <div className="min-w-0">
        {eyebrow ? <p className="eyebrow">{eyebrow}</p> : null}
        <h1 className="mt-1 text-balance text-[1.45rem] font-semibold leading-tight tracking-[-0.03em] text-ink sm:text-[1.65rem]">
          {title}
        </h1>
        {description ? (
          <p className="mt-1.5 max-w-2xl text-[0.84rem] leading-6 text-muted">{description}</p>
        ) : null}
      </div>
      {actions ? (
        <div className="flex shrink-0 flex-wrap items-center gap-2">{actions}</div>
      ) : null}
    </div>
  );
}

/* ------------------------------------------------------------------ */
/* Card                                                                */
/* ------------------------------------------------------------------ */

export function Card({
  children,
  className,
  padding = false,
}: {
  children: ReactNode;
  className?: string;
  padding?: boolean;
}) {
  return (
    <section className={cn('data-card overflow-hidden', padding && 'p-5', className)}>
      {children}
    </section>
  );
}

export function CardHeader({
  title,
  description,
  href,
  linkLabel = 'View all',
  icon,
  action,
}: {
  title: string;
  description?: string;
  href?: string;
  linkLabel?: string;
  icon?: DashboardIconName;
  action?: ReactNode;
}) {
  return (
    <div className="flex items-start justify-between gap-3 border-b border-line px-5 py-4">
      <div className="flex min-w-0 items-center gap-2.5">
        {icon ? (
          <span className="flex h-7 w-7 shrink-0 items-center justify-center rounded-lg border border-line bg-surface-soft text-brand-600 dark:text-brand-300">
            <DashboardIcon name={icon} className="h-3.5 w-3.5" />
          </span>
        ) : null}
        <div className="min-w-0">
          <h2 className="text-[0.9rem] font-semibold leading-5 text-ink">{title}</h2>
          {description ? (
            <p className="mt-0.5 text-[0.74rem] leading-5 text-muted">{description}</p>
          ) : null}
        </div>
      </div>
      {action ??
        (href ? (
          <Link
            to={href}
            className="mt-0.5 hidden shrink-0 text-[0.74rem] font-medium text-brand-600 transition hover:text-brand-700 dark:text-brand-400 dark:hover:text-brand-300 sm:block"
          >
            {linkLabel}
          </Link>
        ) : null)}
    </div>
  );
}

/* ------------------------------------------------------------------ */
/* Stat                                                                */
/* ------------------------------------------------------------------ */

function Sparkline({ values, tone = 'brand' }: { values: number[]; tone?: 'brand' | 'danger' | 'success' }) {
  if (!values.length) return null;
  const width = 132;
  const height = 38;
  const pad = 3;
  const max = Math.max(1, ...values);
  const min = Math.min(0, ...values);
  const span = max - min || 1;
  const step = values.length > 1 ? (width - pad * 2) / (values.length - 1) : 0;
  const points = values.map((value, index) => {
    const x = pad + index * step;
    const y = height - pad - ((value - min) / span) * (height - pad * 2);
    return `${x.toFixed(1)},${y.toFixed(1)}`;
  });
  const area = `M ${pad} ${height - pad} L ${points.join(' L ')} L ${(pad + (values.length - 1) * step).toFixed(1)} ${height - pad} Z`;
  const stroke =
    tone === 'danger' ? 'var(--severity-critical)' : tone === 'success' ? 'var(--posture-good-from)' : 'var(--brand-500)';
  return (
    <svg
      viewBox={`0 0 ${width} ${height}`}
      className="mt-3 h-9 w-full"
      role="img"
      aria-label="Recent activity trend"
      preserveAspectRatio="none"
    >
      <path d={area} fill={stroke} opacity="0.1" />
      <polyline
        points={points.join(' ')}
        fill="none"
        stroke={stroke}
        strokeWidth="2"
        strokeLinecap="round"
        strokeLinejoin="round"
        vectorEffect="non-scaling-stroke"
      />
    </svg>
  );
}

export function StatCard({
  label,
  value,
  detail,
  icon,
  accent,
  meter,
  spark,
  sparkTone = 'brand',
}: {
  label: string;
  value: string | number;
  detail: string;
  icon?: DashboardIconName;
  accent?: boolean;
  meter?: { value: number; max: number };
  spark?: number[];
  sparkTone?: 'brand' | 'danger' | 'success';
}) {
  const percent = meter && meter.max > 0 ? Math.min(100, (meter.value / meter.max) * 100) : 0;
  return (
    <div
      className={cn(
        'data-card group relative overflow-hidden p-4 transition sm:p-5',
        accent && 'border-brand-400/40 shadow-[var(--glow-brand)]',
      )}
    >
      <div className="flex items-start justify-between gap-3">
        <div className="min-w-0">
          <p className="text-[0.67rem] font-semibold uppercase tracking-[0.13em] text-muted">{label}</p>
          <p className="metric-value mt-2.5 text-[1.65rem] font-semibold leading-none text-ink">{value}</p>
        </div>
        {icon ? (
          <span
            className={cn(
              'flex h-9 w-9 shrink-0 items-center justify-center rounded-xl border text-brand-600 transition group-hover:scale-105 dark:text-brand-300',
              accent ? 'border-brand-400/40 bg-brand-50' : 'border-line bg-surface-soft',
            )}
          >
            <DashboardIcon name={icon} className="h-4 w-4" />
          </span>
        ) : null}
      </div>
      {spark ? <Sparkline values={spark} tone={sparkTone} /> : null}
      {meter ? (
        <div className="mt-3 h-1.5 overflow-hidden rounded-full bg-surface-soft">
          <div
            className="h-full rounded-full bg-gradient-to-r from-brand-400 to-brand-600"
            style={{ width: `${percent}%` }}
          />
        </div>
      ) : null}
      <p className="mt-2 text-[0.74rem] leading-5 text-muted">{detail}</p>
    </div>
  );
}

/* ------------------------------------------------------------------ */
/* Notice                                                              */
/* ------------------------------------------------------------------ */

type NoticeTone = 'info' | 'success' | 'warning' | 'danger';

const noticeTones: Record<NoticeTone, string> = {
  info: 'border-brand-200 bg-brand-50/50 dark:border-brand-500/25 dark:bg-brand-500/[0.07]',
  success: 'border-emerald-200 bg-emerald-50/60 dark:border-emerald-500/25 dark:bg-emerald-500/[0.08]',
  warning: 'border-amber-200 bg-amber-50/60 dark:border-amber-500/25 dark:bg-amber-500/[0.08]',
  danger: 'border-red-200 bg-red-50/60 dark:border-red-500/25 dark:bg-red-500/[0.08]',
};

export function Notice({
  tone = 'info',
  title,
  children,
  action,
  icon,
}: {
  tone?: NoticeTone;
  title?: string;
  children?: ReactNode;
  action?: ReactNode;
  icon?: DashboardIconName;
}) {
  return (
    <div
      role={tone === 'danger' ? 'alert' : 'status'}
      className={cn(
        'flex flex-col gap-3 rounded-xl border px-5 py-4 sm:flex-row sm:items-start sm:justify-between',
        noticeTones[tone],
      )}
    >
      <div className="flex min-w-0 items-start gap-3">
        {icon ? <DashboardIcon name={icon} className="mt-0.5 h-4 w-4 text-muted" /> : null}
        <div className="min-w-0">
          {title ? <p className="text-[0.85rem] font-semibold leading-5 text-ink">{title}</p> : null}
          {children ? (
            <div className="text-[0.8rem] leading-5 text-muted [&:not(:first-child)]:mt-0.5">
              {children}
            </div>
          ) : null}
        </div>
      </div>
      {action ? <div className="shrink-0 sm:pl-3">{action}</div> : null}
    </div>
  );
}

/* ------------------------------------------------------------------ */
/* Table                                                               */
/* ------------------------------------------------------------------ */

export function Table({
  children,
  caption,
  className,
}: {
  children: ReactNode;
  caption: string;
  className?: string;
}) {
  return (
    <div className="overflow-x-auto">
      <table className={cn('w-full border-collapse text-left', className)}>
        <caption className="sr-only">{caption}</caption>
        {children}
      </table>
    </div>
  );
}

export function TableHead({ children }: { children: ReactNode }) {
  return (
    <thead className="border-b border-line bg-surface-soft/60">
      <tr>{children}</tr>
    </thead>
  );
}

export function Th({
  children,
  className,
  align = 'left',
}: {
  children: ReactNode;
  className?: string;
  align?: 'left' | 'right';
}) {
  return (
    <th
      scope="col"
      className={cn(
        'px-4 py-2.5 text-[0.75rem] font-semibold text-muted',
        align === 'right' ? 'text-right' : 'text-left',
        className,
      )}
    >
      {children}
    </th>
  );
}

/* ------------------------------------------------------------------ */
/* Empty state                                                         */
/* ------------------------------------------------------------------ */

export function EmptyState({
  tone = 'default',
  title,
  body,
  children,
}: {
  icon?: unknown;
  tone?: 'default' | 'success';
  title: string;
  body: string;
  children?: ReactNode;
}) {
  return (
    <div className="px-5 py-10 text-center">
      <span
        className={cn(
          'mx-auto flex h-12 w-12 items-center justify-center rounded-2xl border',
          tone === 'success'
            ? 'border-emerald-200 bg-emerald-50 text-emerald-600 dark:border-emerald-500/25 dark:bg-emerald-500/10 dark:text-emerald-300'
            : 'border-line bg-surface-soft text-muted',
        )}
        aria-hidden="true"
      >
        <svg viewBox="0 0 24 24" className="h-6 w-6" fill="none" stroke="currentColor" strokeWidth="1.6">
          {tone === 'success' ? (
            <path d="m5 12 4.2 4.2L19 6.5" strokeLinecap="round" strokeLinejoin="round" />
          ) : (
            <>
              <path d="M12 3 5 6v5.5c0 4.4 2.9 7.6 7 9.5 4.1-1.9 7-5.1 7-9.5V6l-7-3Z" strokeLinejoin="round" />
              <path d="M12 8.5v4.2M12 16h.01" strokeLinecap="round" />
            </>
          )}
        </svg>
      </span>
      <p className="mt-4 text-[0.88rem] font-semibold text-ink">{title}</p>
      <p className="mx-auto mt-1.5 max-w-sm text-[0.8rem] leading-5 text-muted">{body}</p>
      {children ? <div className="mt-5">{children}</div> : null}
      {tone === 'success' ? <span className="sr-only">No issues</span> : null}
    </div>
  );
}

/* ------------------------------------------------------------------ */
/* Card list                                                           */
/* ------------------------------------------------------------------ */

export function CardList<T>({
  items,
  keyOf,
  renderItem,
  empty,
  max = 25,
  expandable = true,
  footerHref,
  footerLabel,
  layout = 'divide',
  className,
}: {
  items: T[];
  keyOf: (item: T, index: number) => string;
  renderItem: (item: T, index: number) => ReactNode;
  empty?: ReactNode;
  max?: number;
  expandable?: boolean;
  footerHref?: string;
  footerLabel?: string;
  layout?: 'divide' | 'grid';
  className?: string;
}) {
  const [expanded, setExpanded] = useState(false);
  if (!items.length) return <>{empty ?? null}</>;

  const limit = expanded ? items.length : Math.min(items.length, max);
  const overCap = items.length > limit;

  return (
    <>
      <div
        className={cn(
          layout === 'grid' ? cn('grid gap-3 p-5 md:grid-cols-2') : 'divide-y divide-line',
          className,
        )}
      >
        {items.slice(0, limit).map((item, index) => (
          <div key={keyOf(item, index)}>{renderItem(item, index)}</div>
        ))}
      </div>
      {overCap || footerHref ? (
        <div className="flex flex-wrap items-center justify-between gap-3 border-t border-line px-5 py-3">
          <p className="text-[0.8rem] text-muted">
            Showing {limit.toLocaleString()} of {items.length.toLocaleString()}
          </p>
          <div className="flex items-center gap-3">
            {overCap && expandable ? (
              <button
                type="button"
                onClick={() => setExpanded((value) => !value)}
                className="text-[0.8rem] font-medium text-brand-600 hover:text-brand-700 dark:text-brand-400"
              >
                {expanded ? 'Show fewer' : `Show all ${items.length.toLocaleString()}`}
              </button>
            ) : null}
            {footerHref ? (
              <Link
                to={footerHref}
                className="text-[0.8rem] font-medium text-brand-600 hover:text-brand-700 dark:text-brand-400"
              >
                {footerLabel ?? 'View all'}
              </Link>
            ) : null}
          </div>
        </div>
      ) : null}
    </>
  );
}

/* ------------------------------------------------------------------ */
/* Locked notice                                                       */
/* ------------------------------------------------------------------ */

export function LockedNotice({
  title,
  body,
  children,
  tone = 'info',
}: {
  title: string;
  body: string;
  children?: ReactNode;
  tone?: NoticeTone;
}) {
  return (
    <Notice tone={tone} title={title} action={children}>
      {body}
    </Notice>
  );
}

export function SuccessIcon() {
  return <span className="sr-only">Success</span>;
}
