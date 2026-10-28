import type { ReactNode } from 'react';
import { cn, titleCase } from '../../lib/utils';
import type { CheckStatus, Severity } from '../../lib/types';

const severityStyles: Record<Severity, string> = {
  critical:
    'border-red-200 bg-red-50 text-red-700 dark:border-red-500/35 dark:bg-red-500/10 dark:text-red-300',
  high: 'border-orange-200 bg-orange-50 text-orange-700 dark:border-orange-500/35 dark:bg-orange-500/10 dark:text-orange-300',
  medium:
    'border-amber-200 bg-amber-50 text-amber-800 dark:border-amber-500/35 dark:bg-amber-500/10 dark:text-amber-300',
  low: 'border-green-200 bg-green-50 text-green-700 dark:border-emerald-500/35 dark:bg-emerald-500/10 dark:text-emerald-300',
  info: 'border-line bg-surface-soft text-muted-strong dark:border-white/10 dark:bg-white/5 dark:text-slate-300',
};

const statusStyles: Record<CheckStatus, string> = {
  pass: 'border-emerald-200 bg-emerald-50 text-emerald-700 dark:border-emerald-500/35 dark:bg-emerald-500/10 dark:text-emerald-300',
  warn: 'border-amber-200 bg-amber-50 text-amber-800 dark:border-amber-500/35 dark:bg-amber-500/10 dark:text-amber-300',
  fail: 'border-red-200 bg-red-50 text-red-700 dark:border-red-500/35 dark:bg-red-500/10 dark:text-red-300',
  confirmed:
    'border-sky-200 bg-sky-50 text-sky-700 dark:border-sky-500/35 dark:bg-sky-500/10 dark:text-sky-300',
  unknown:
    'border-line bg-surface-soft text-muted-strong dark:border-white/10 dark:bg-white/5 dark:text-slate-300',
  info: 'border-line bg-surface-soft text-muted-strong dark:border-white/10 dark:bg-white/5 dark:text-slate-300',
};

const dotStyles: Record<Severity, string> = {
  critical: 'bg-red-600',
  high: 'bg-orange-600',
  medium: 'bg-amber-600',
  low: 'bg-green-600',
  info: 'bg-slate-500',
};

export function Badge({
  className,
  children,
  variant,
  size,
}: {
  className?: string;
  children: ReactNode;
  variant?: 'brand' | 'text' | 'muted' | 'status' | 'critical' | 'high' | 'medium' | 'low';
  size?: 'sm' | 'md' | 'lg';
}) {
  const variantClass = variant
    ? {
        brand: 'border-brand-200 bg-brand-50 text-brand-700 dark:border-brand-500/30 dark:bg-brand-500/10 dark:text-brand-300',
        text: 'border-line bg-surface text-ink',
        muted: 'border-line bg-surface-soft text-muted',
        status: 'border-emerald-200 bg-emerald-50 text-emerald-700 dark:border-emerald-500/30 dark:bg-emerald-500/10 dark:text-emerald-300',
        critical: 'border-red-200 bg-red-50 text-red-700 dark:border-red-500/30 dark:bg-red-500/10 dark:text-red-300',
        high: 'border-orange-200 bg-orange-50 text-orange-700 dark:border-orange-500/30 dark:bg-orange-500/10 dark:text-orange-300',
        medium: 'border-amber-200 bg-amber-50 text-amber-800 dark:border-amber-500/30 dark:bg-amber-500/10 dark:text-amber-300',
        low: 'border-green-200 bg-green-50 text-green-700 dark:border-emerald-500/30 dark:bg-emerald-500/10 dark:text-emerald-300',
      }[variant]
    : '';
  const sizeClass = size
    ? { sm: 'px-1.5 py-0 text-[0.62rem]', md: 'px-1.5 py-0.5 text-[0.68rem]', lg: 'px-2 py-1 text-[0.74rem]' }[size]
    : '';
  return (
    <span
      className={cn(
        'inline-flex items-center gap-1.5 rounded-sm border px-1.5 py-0.5 text-[0.68rem] font-semibold',
        variantClass,
        sizeClass,
        className,
      )}
    >
      {children}
    </span>
  );
}

export function SeverityBadge({
  severity,
  className,
}: {
  severity: Severity;
  className?: string;
}) {
  return <Badge className={cn(severityStyles[severity], className)}>{severity}</Badge>;
}

export function StatusBadge({
  status,
  className,
}: {
  status: CheckStatus;
  className?: string;
}) {
  return (
    <Badge className={cn(statusStyles[status], className)}>{titleCase(status)}</Badge>
  );
}

export function RiskBadge({ risk, className }: { risk: Severity; className?: string }) {
  return (
    <Badge className={cn('gap-1.5 px-2 py-0.5 text-[0.7rem]', severityStyles[risk], className)}>
      <span className={cn('h-1.5 w-1.5 rounded-full', dotStyles[risk])} />
      {risk} risk
    </Badge>
  );
}

export function Dot({ severity, className }: { severity?: Severity; className?: string }) {
  return (
    <span
      aria-hidden="true"
      className={cn(
        'h-1.5 w-1.5 shrink-0 rounded-full',
        severity ? dotStyles[severity] : 'bg-muted',
        className,
      )}
    />
  );
}
