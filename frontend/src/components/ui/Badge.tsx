import type { ReactNode } from 'react';
import { cn, titleCase } from '../../lib/utils';
import type { CheckStatus, Severity } from '../../lib/types';

const severityStyles: Record<Severity, string> = {
  critical:
    'bg-red-50 text-red-700 ring-red-200 dark:bg-red-500/10 dark:text-red-300 dark:ring-red-500/25',
  high: 'bg-orange-50 text-orange-700 ring-orange-200 dark:bg-orange-500/10 dark:text-orange-300 dark:ring-orange-500/25',
  medium:
    'bg-amber-50 text-amber-700 ring-amber-200 dark:bg-amber-500/10 dark:text-amber-300 dark:ring-amber-500/25',
  low: 'bg-sky-50 text-sky-700 ring-sky-200 dark:bg-sky-500/10 dark:text-sky-300 dark:ring-sky-500/25',
  info: 'bg-slate-100 text-slate-600 ring-slate-200 dark:bg-white/5 dark:text-slate-300 dark:ring-white/10',
};

const statusStyles: Record<CheckStatus, string> = {
  pass: 'bg-emerald-50 text-emerald-700 ring-emerald-200 dark:bg-emerald-500/10 dark:text-emerald-300 dark:ring-emerald-500/25',
  warn: 'bg-amber-50 text-amber-700 ring-amber-200 dark:bg-amber-500/10 dark:text-amber-300 dark:ring-amber-500/25',
  fail: 'bg-red-50 text-red-700 ring-red-200 dark:bg-red-500/10 dark:text-red-300 dark:ring-red-500/25',
  confirmed:
    'bg-teal-50 text-teal-700 ring-teal-200 dark:bg-teal-500/10 dark:text-teal-300 dark:ring-teal-500/25',
  unknown:
    'bg-slate-100 text-slate-600 ring-slate-200 dark:bg-white/5 dark:text-slate-300 dark:ring-white/10',
  info: 'bg-sky-50 text-sky-700 ring-sky-200 dark:bg-sky-500/10 dark:text-sky-300 dark:ring-sky-500/25',
};

const dotStyles: Record<Severity, string> = {
  critical: 'bg-red-500',
  high: 'bg-orange-500',
  medium: 'bg-amber-500',
  low: 'bg-sky-500',
  info: 'bg-slate-400',
};

export function Badge({
  className,
  children,
}: {
  className?: string;
  children: ReactNode;
}) {
  return (
    <span
      className={cn(
        'inline-flex items-center gap-1.5 rounded px-2.5 py-1 text-[0.68rem] font-bold tracking-[0.04em] ring-1 ring-inset',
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
    <Badge className={cn('px-3 py-1.5 text-[0.72rem]', severityStyles[risk], className)}>
      <span className={cn('h-1.5 w-1.5 rounded-full', dotStyles[risk])} />
      {risk} risk
    </Badge>
  );
}

export function Dot({ severity, className }: { severity: Severity; className?: string }) {
  return <span aria-hidden="true" className={cn('h-2 w-2 rounded-full', dotStyles[severity], className)} />;
}
