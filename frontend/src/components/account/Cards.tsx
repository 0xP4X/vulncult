import { useState } from 'react';
import type { ReactNode } from 'react';
import { Link, useLocation } from 'react-router-dom';
import { navItemFor } from '../../pages/account/navigation';
import { EmptyArt, artForPath, type EmptyArtName } from '../graphics/EmptyArt';
import { cn } from '../../lib/utils';
import { DashboardIcon, type DashboardIconName } from './DashboardIcon';

/* ------------------------------------------------------------------ */
/* Page header                                                         */
/* ------------------------------------------------------------------ */

export function PageHeader({
  title,
  description,
  actions,
}: {
  title: string;
  description?: string;
  actions?: ReactNode;
}) {
  const { pathname } = useLocation();
  const icon = navItemFor(pathname)?.icon;
  return (
    <div className="flex flex-col gap-3 border-b border-line pb-4 sm:flex-row sm:items-end sm:justify-between">
      <div className="flex min-w-0 items-start gap-3">
        {icon ? (
          <span className="mt-0.5 flex size-9 shrink-0 items-center justify-center rounded-md border border-brand-200 bg-brand-50 text-brand-600 dark:border-brand-500/25 dark:bg-brand-500/10 dark:text-brand-300">
            <DashboardIcon name={icon} weight="duotone" className="h-[18px] w-[18px]" />
          </span>
        ) : null}
        <div className="min-w-0">
          <h1 className="text-[1.15rem] font-semibold leading-tight text-ink">{title}</h1>
          {description ? (
            <p className="mt-1 max-w-2xl text-[0.8rem] leading-5 text-muted">{description}</p>
          ) : null}
        </div>
      </div>
      {actions ? <div className="flex shrink-0 flex-wrap items-center gap-2">{actions}</div> : null}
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
    <section
      className={cn(
        'overflow-hidden rounded-sm border border-line bg-surface',
        padding && 'p-5',
        className,
      )}
    >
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
    <div className="flex items-start justify-between gap-3 border-b border-line px-5 py-3">
      <div className="flex min-w-0 items-center gap-2">
        {icon ? <DashboardIcon name={icon} className="h-3.5 w-3.5 text-muted" /> : null}
        <div className="min-w-0">
          <h2 className="text-[0.85rem] font-semibold leading-5 text-ink">{title}</h2>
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

export function StatCard({
  label,
  value,
  detail,
  icon,
  accent,
  meter,
}: {
  label: string;
  value: string | number;
  detail: string;
  icon?: DashboardIconName;
  accent?: boolean;
  meter?: { value: number; max: number };
}) {
  const percent = meter && meter.max > 0 ? Math.min(100, (meter.value / meter.max) * 100) : 0;
  return (
    <div className={cn('border bg-surface px-5 py-4', accent ? 'border-brand-300' : 'border-line')}>
      <div className="flex items-center justify-between gap-2">
        <p className="text-[0.75rem] font-medium text-muted">{label}</p>
        {icon ? <DashboardIcon name={icon} className="h-4 w-4 text-muted" /> : null}
      </div>
      <p className="mt-2 font-mono text-[1.35rem] font-medium leading-none tabular-nums text-ink">{value}</p>
      {meter ? (
        <div className="mt-2 h-1.5 overflow-hidden bg-surface-soft">
          <div className="h-full bg-brand-500" style={{ width: `${percent}%` }} />
        </div>
      ) : null}
      <p className="mt-1.5 text-[0.75rem] leading-5 text-muted">{detail}</p>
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
        'flex flex-col gap-3 rounded-sm border px-5 py-4 sm:flex-row sm:items-start sm:justify-between',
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
  art,
  children,
}: {
  icon?: unknown;
  tone?: 'default' | 'success';
  title: string;
  body: string;
  /** Illustration; defaults to the one for the current account page. */
  art?: EmptyArtName;
  children?: ReactNode;
}) {
  const { pathname } = useLocation();
  const name = art ?? (tone === 'success' ? 'clear' : artForPath(pathname));
  return (
    <div className="px-5 py-12 text-center">
      <EmptyArt name={name} className="mx-auto h-16 w-auto" />
      <p className="mt-4 text-[0.88rem] font-semibold text-ink">{title}</p>
      <p className="mx-auto mt-1.5 max-w-sm text-[0.8rem] leading-5 text-muted">{body}</p>
      {children ? <div className="mt-5 flex flex-wrap justify-center gap-2">{children}</div> : null}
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
