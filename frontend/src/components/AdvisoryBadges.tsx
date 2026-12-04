import type { AdvisorySeverity, AdvisoryStatus } from '../lib/types';
import { cn, isUnscoredSeverity, NOT_SCORED_LABEL, titleCase } from '../lib/utils';
import { Badge } from './ui/Badge';

const severityStyles: Record<AdvisorySeverity, string> = {
  critical:
    'bg-red-50 text-red-700 ring-red-200 dark:bg-red-500/10 dark:text-red-300 dark:ring-red-500/30',
  high: 'bg-orange-50 text-orange-700 ring-orange-200 dark:bg-orange-500/10 dark:text-orange-300 dark:ring-orange-500/30',
  medium:
    'bg-amber-50 text-amber-800 ring-amber-200 dark:bg-amber-500/10 dark:text-amber-300 dark:ring-amber-500/30',
  low: 'bg-green-50 text-green-700 ring-green-200 dark:bg-emerald-500/10 dark:text-emerald-300 dark:ring-emerald-500/30',
  info: 'bg-surface-soft text-muted-strong ring-line dark:bg-white/5 dark:text-slate-300 dark:ring-white/10',
  unknown:
    'bg-surface-soft text-muted-strong ring-line dark:bg-white/5 dark:text-slate-300 dark:ring-white/10',
};

const statusStyles: Record<AdvisoryStatus, string> = {
  imported:
    'bg-surface-soft text-muted-strong ring-line dark:bg-white/5 dark:text-slate-300 dark:ring-white/10',
  reviewed:
    'bg-green-50 text-green-700 ring-green-200 dark:bg-emerald-500/10 dark:text-emerald-300 dark:ring-emerald-500/30',
  check_ready:
    'bg-sky-50 text-sky-700 ring-sky-200 dark:bg-sky-500/10 dark:text-sky-300 dark:ring-sky-500/30',
  lab_verified:
    'bg-emerald-50 text-emerald-700 ring-emerald-200 dark:bg-emerald-500/10 dark:text-emerald-300 dark:ring-emerald-500/30',
  retired:
    'bg-surface-soft text-muted-strong ring-line dark:bg-white/5 dark:text-slate-300 dark:ring-white/10',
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
  score?: number | string | null;
}) {
  const numericScore = typeof score === 'string' ? parseFloat(score) : score;
  return (
    <Badge className={cn(severityStyles[severity] ?? severityStyles.unknown)}>
      {isUnscoredSeverity(severity) ? NOT_SCORED_LABEL : severity}
      {numericScore !== null && numericScore !== undefined && !isNaN(numericScore) ? ` ${numericScore.toFixed(1)}` : ''}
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
    <Badge className="bg-red-50 text-red-700 ring-red-200 dark:bg-red-500/10 dark:text-red-300 dark:ring-red-500/30">
      {ransomware ? 'KEV · ransomware' : 'Known exploited'}
    </Badge>
  );
}
