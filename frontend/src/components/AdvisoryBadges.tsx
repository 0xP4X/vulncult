import type { AdvisorySeverity, AdvisoryStatus } from '../lib/types';
import { cn, titleCase } from '../lib/utils';
import { Badge } from './ui/Badge';

const severityStyles: Record<AdvisorySeverity, string> = {
  critical:
    'bg-red-50 text-red-700 ring-red-200 dark:bg-red-500/10 dark:text-red-300 dark:ring-red-500/25',
  high: 'bg-orange-50 text-orange-700 ring-orange-200 dark:bg-orange-500/10 dark:text-orange-300 dark:ring-orange-500/25',
  medium:
    'bg-amber-50 text-amber-700 ring-amber-200 dark:bg-amber-500/10 dark:text-amber-300 dark:ring-amber-500/25',
  low: 'bg-sky-50 text-sky-700 ring-sky-200 dark:bg-sky-500/10 dark:text-sky-300 dark:ring-sky-500/25',
  info: 'bg-slate-100 text-slate-600 ring-slate-200 dark:bg-white/5 dark:text-slate-300 dark:ring-white/10',
  unknown:
    'bg-slate-100 text-slate-600 ring-slate-200 dark:bg-white/5 dark:text-slate-300 dark:ring-white/10',
};

const statusStyles: Record<AdvisoryStatus, string> = {
  imported:
    'bg-slate-100 text-slate-600 ring-slate-200 dark:bg-white/5 dark:text-slate-300 dark:ring-white/10',
  reviewed:
    'bg-sky-50 text-sky-700 ring-sky-200 dark:bg-sky-500/10 dark:text-sky-300 dark:ring-sky-500/25',
  check_ready:
    'bg-violet-50 text-violet-700 ring-violet-200 dark:bg-violet-500/10 dark:text-violet-300 dark:ring-violet-500/25',
  lab_verified:
    'bg-emerald-50 text-emerald-700 ring-emerald-200 dark:bg-emerald-500/10 dark:text-emerald-300 dark:ring-emerald-500/25',
  retired:
    'bg-slate-100 text-slate-500 ring-slate-200 dark:bg-white/5 dark:text-slate-400 dark:ring-white/10',
};

const statusLabels: Record<AdvisoryStatus, string> = {
  imported: 'Metadata only',
  reviewed: 'Reviewed',
  check_ready: 'Check ready',
  lab_verified: 'Validated',
  retired: 'Retired',
};

export function AdvisorySeverityBadge({
  severity,
  score,
}: {
  severity: AdvisorySeverity;
  score?: number | null;
}) {
  return (
    <Badge className={cn(severityStyles[severity] ?? severityStyles.unknown)}>
      {severity === 'unknown' ? 'Not scored' : severity}
      {score !== null && score !== undefined ? ` ${score.toFixed(1)}` : ''}
    </Badge>
  );
}

export function AdvisoryStatusBadge({ status }: { status: AdvisoryStatus }) {
  return (
    <Badge className={cn(statusStyles[status] ?? statusStyles.imported)}>
      {statusLabels[status] ?? titleCase(status)}
    </Badge>
  );
}

export function ExploitedBadge({ ransomware = false }: { ransomware?: boolean }) {
  return (
    <Badge className="bg-red-50 text-red-700 ring-red-200 dark:bg-red-500/10 dark:text-red-300 dark:ring-red-500/25">
      {ransomware ? 'KEV · ransomware' : 'Known exploited'}
    </Badge>
  );
}
