import { useState } from 'react';
import type { ReactNode } from 'react';
import { Link } from 'react-router-dom';
import { CheckCircle, Info, Lock, WarningCircle } from '@phosphor-icons/react';
import type { Icon } from '@phosphor-icons/react';
import { cn } from '../../lib/utils';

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
  return (
    <div className="flex flex-col gap-2 pb-4 border-b border-line sm:flex-row sm:items-end sm:justify-between">
      <div className="min-w-0">
        <h1 className="text-[1.15rem] font-bold leading-tight tracking-[-0.01em] text-ink">
          {title}
        </h1>
        {description ? (
          <p className="mt-1 max-w-2xl text-[0.8rem] leading-5 text-muted">{description}</p>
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
    <section
      className={cn(
        'overflow-hidden rounded-sm border border-line bg-surface',
        padding && 'p-4',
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
  icon: IconComponent,
  action,
}: {
  title: string;
  description?: string;
  href?: string;
  linkLabel?: string;
  icon?: Icon;
  action?: ReactNode;
}) {
  return (
    <div className="flex items-start justify-between gap-3 border-b border-line px-4 py-2.5">
      <div className="flex min-w-0 items-center gap-2">
        {IconComponent ? (
          <IconComponent className="h-3.5 w-3.5 shrink-0 text-muted" weight="bold" />
        ) : null}
        <div className="min-w-0">
          <h2 className="text-[0.82rem] font-semibold leading-5 text-ink">
            {title}
          </h2>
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
  icon: IconComponent,
  accent,
  meter,
}: {
  label: string;
  value: string | number;
  detail: string;
  icon: Icon;
  accent?: boolean;
  meter?: { value: number; max: number };
}) {
  const percent = meter && meter.max > 0 ? Math.min(100, (meter.value / meter.max) * 100) : 0;
  return (
    <div
      className={cn(
        'border bg-surface px-4 py-3',
        accent ? 'border-brand-300 dark:border-brand-500/30' : 'border-line',
      )}
    >
      <div className="flex items-start justify-between gap-2">
        <p className="text-[0.74rem] font-medium text-muted">{label}</p>
        <IconComponent
          className={cn('h-3.5 w-3.5 shrink-0', accent ? 'text-brand-500' : 'text-muted')}
          weight="bold"
        />
      </div>
      <p className="mt-1.5 text-[1.35rem] font-semibold leading-none tracking-[-0.01em] tabular-nums text-ink">
        {value}
      </p>
      {meter ? (
        <div className="mt-1.5 h-1 overflow-hidden rounded-full bg-surface-soft">
          <div className="h-full rounded-full bg-brand-500" style={{ width: `${percent}%` }} />
        </div>
      ) : null}
      <p className="mt-1 text-[0.74rem] leading-4 text-muted">{detail}</p>
    </div>
  );
}

/* ------------------------------------------------------------------ */
/* Notice                                                              */
/* ------------------------------------------------------------------ */

type NoticeTone = 'info' | 'success' | 'warning' | 'danger';

const noticeTones: Record<
  NoticeTone,
  { wrap: string; icon: string }
> = {
  info: {
    wrap: 'border-brand-200 bg-brand-50/50 dark:border-brand-500/25 dark:bg-brand-500/[0.07]',
    icon: 'text-brand-600 dark:text-brand-300',
  },
  success: {
    wrap: 'border-emerald-200 bg-emerald-50/60 dark:border-emerald-500/25 dark:bg-emerald-500/[0.08]',
    icon: 'text-emerald-600 dark:text-emerald-300',
  },
  warning: {
    wrap: 'border-amber-200 bg-amber-50/60 dark:border-amber-500/25 dark:bg-amber-500/[0.08]',
    icon: 'text-amber-600 dark:text-amber-300',
  },
  danger: {
    wrap: 'border-red-200 bg-red-50/60 dark:border-red-500/25 dark:bg-red-500/[0.08]',
    icon: 'text-red-600 dark:text-red-300',
  },
};

const noticeIcons: Record<NoticeTone, Icon> = {
  info: Info,
  success: CheckCircle,
  warning: WarningCircle,
  danger: WarningCircle,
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
  icon?: Icon;
}) {
  const IconComponent = icon ?? noticeIcons[tone];
  return (
    <div
      role={tone === 'danger' ? 'alert' : 'status'}
      className={cn(
        'flex flex-col gap-3 rounded-lg border px-4 py-3.5 sm:flex-row sm:items-start sm:justify-between',
        noticeTones[tone].wrap,
      )}
    >
      <div className="flex min-w-0 items-start gap-2.5">
        <IconComponent
          className={cn('mt-0.5 h-4 w-4 shrink-0', noticeTones[tone].icon)}
          weight={tone === 'success' ? 'fill' : 'regular'}
        />
        <div className="min-w-0">
          {title ? (
            <p className="text-[0.875rem] font-semibold leading-5 text-ink">{title}</p>
          ) : null}
          {children ? (
            <div className="text-[0.8125rem] leading-5 text-muted [&:not(:first-child)]:mt-0.5">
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
  icon: IconComponent,
  tone = 'default',
  title,
  body,
  children,
}: {
  icon: Icon;
  tone?: 'default' | 'success';
  title: string;
  body: string;
  children?: ReactNode;
}) {
  return (
    <div className="flex flex-col items-center justify-center px-5 py-12 text-center">
      <span
        className={cn(
          'mx-auto flex h-10 w-10 items-center justify-center rounded-full',
          tone === 'success'
            ? 'bg-emerald-50 text-emerald-600 dark:bg-emerald-500/10 dark:text-emerald-300'
            : 'bg-surface-soft text-muted',
        )}
      >
        <IconComponent
          className="h-4.5 w-4.5"
          weight={tone === 'success' ? 'fill' : undefined}
        />
      </span>
      <p className="mt-3 text-[0.875rem] font-semibold text-ink">{title}</p>
      <p className="mx-auto mt-1 max-w-sm text-[0.8125rem] leading-5 text-muted">{body}</p>
      {children ? <div className="mt-4">{children}</div> : null}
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
          layout === 'grid' ? cn('grid gap-3 p-4 md:grid-cols-2') : 'divide-y divide-line',
          className,
        )}
      >
        {items.slice(0, limit).map((item, index) => renderItem(item, index))}
      </div>
      {overCap || footerHref ? (
        <div className="flex flex-wrap items-center justify-between gap-3 border-t border-line px-4 py-3">
          <p className="text-[0.8125rem] text-muted">
            Showing {limit.toLocaleString()} of {items.length.toLocaleString()}
          </p>
          <div className="flex items-center gap-3">
            {overCap && expandable ? (
              <button
                type="button"
                onClick={() => setExpanded((value) => !value)}
                className="text-[0.8125rem] font-medium text-brand-600 hover:text-brand-700 dark:text-brand-400"
              >
                {expanded ? 'Show fewer' : `Show all ${items.length.toLocaleString()}`}
              </button>
            ) : null}
            {footerHref ? (
              <Link
                to={footerHref}
                className="text-[0.8125rem] font-medium text-brand-600 hover:text-brand-700 dark:text-brand-400"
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
    <Notice
      tone={tone}
      title={title}
      action={children}
      icon={tone === 'danger' ? WarningCircle : tone === 'warning' ? WarningCircle : Lock}
    >
      {body}
    </Notice>
  );
}

export function SuccessIcon() {
  return <CheckCircle className="h-4 w-4 shrink-0 text-emerald-600" weight="fill" />;
}
