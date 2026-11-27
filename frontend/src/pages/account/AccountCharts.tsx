import { useId } from 'react';
import type { ModuleInsight, Severity, TrendPoint } from '../../lib/types';
import { cn, formatDay } from '../../lib/utils';

const severityColors: Record<Severity, string> = {
  critical: 'bg-severity-critical',
  high: 'bg-severity-high',
  medium: 'bg-severity-medium',
  low: 'bg-severity-low',
  info: 'bg-severity-info',
};

const gaugeColors: Record<string, string> = {
  A: 'text-posture-good-from',
  B: 'text-posture-good-from',
  C: 'text-posture-fair-from',
  D: 'text-posture-poor-from',
  F: 'text-posture-bad-from',
  '—': 'text-muted',
};

function downsampleDaily(data: TrendPoint[], maxPoints = 90): TrendPoint[] {
  if (data.length <= maxPoints) return data;
  const bucketSize = Math.ceil(data.length / maxPoints);
  const buckets: TrendPoint[] = [];
  for (let index = 0; index < data.length; index += bucketSize) {
    const bucket = data.slice(index, index + bucketSize);
    buckets.push({
      date: bucket[0].date,
      scans: bucket.reduce((total, point) => total + point.scans, 0),
      findings: bucket.reduce((total, point) => total + point.findings, 0),
    });
  }
  return buckets;
}

export function TrendChart({ data }: { data: TrendPoint[] }) {
  const gradientId = useId().replace(/:/g, '');
  const series = downsampleDaily(data);
  const width = 640;
  const height = 190;
  const left = 6;
  const right = 6;
  const top = 12;
  const bottom = 28;
  const chartWidth = width - left - right;
  const chartHeight = height - top - bottom;
  const maxFindings = Math.max(1, ...series.map((point) => point.findings));
  const maxScans = Math.max(1, ...series.map((point) => point.scans));
  const step = series.length > 1 ? chartWidth / (series.length - 1) : chartWidth;
  const points = series.map((point, index) => {
    const x = left + index * step;
    const y = top + chartHeight - (point.findings / maxFindings) * chartHeight;
    return { ...point, x, y };
  });
  const line = points.map((point) => `${point.x.toFixed(1)},${point.y.toFixed(1)}`).join(' ');
  const area = points.length
    ? `M ${points[0].x.toFixed(1)} ${top + chartHeight} L ${points
        .map((point) => `${point.x.toFixed(1)} ${point.y.toFixed(1)}`)
        .join(' L ')} L ${points[points.length - 1].x.toFixed(1)} ${top + chartHeight} Z`
    : '';
  const barWidth = Math.max(1.5, Math.min(6, chartWidth / Math.max(1, series.length) / 2.6));
  const showDots = points.length <= 45;
  const labelIndexes = series.length
    ? Array.from(new Set([0, Math.floor((series.length - 1) / 2), series.length - 1]))
    : [];
  const totals = data.reduce(
    (result, point) => ({ scans: result.scans + point.scans, findings: result.findings + point.findings }),
    { scans: 0, findings: 0 },
  );

  return (
    <figure>
      <div className="mb-3 flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-4 text-[0.66rem] font-semibold text-muted">
          <span className="inline-flex items-center gap-1.5">
            <span className="h-2 w-2 rounded-full bg-brand-500" />
            Findings
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="h-2 w-2 rounded-sm bg-brand-500/25" />
            Scans
          </span>
        </div>
        <p className="text-[0.66rem] text-muted">
          {totals.findings.toLocaleString()} findings · {totals.scans.toLocaleString()} scans
        </p>
      </div>
      <svg
        viewBox={`0 0 ${width} ${height}`}
        role="img"
        aria-label={`Findings and scan activity for the last ${data.length} days`}
        className="h-[170px] w-full overflow-visible sm:h-[190px]"
      >
        <defs>
          <linearGradient id={gradientId} x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" className="text-brand-500" stopColor="currentColor" stopOpacity="0.22" />
            <stop offset="100%" className="text-brand-500" stopColor="currentColor" stopOpacity="0" />
          </linearGradient>
        </defs>
        {[0, 0.5, 1].map((fraction) => (
          <line
            key={fraction}
            x1={left}
            x2={width - right}
            y1={top + chartHeight * fraction}
            y2={top + chartHeight * fraction}
            className="stroke-line"
            strokeWidth="1"
            strokeDasharray={fraction === 0 ? undefined : '3 5'}
          />
        ))}
        {points.map((point) => {
          const barHeight = (point.scans / maxScans) * 28;
          return (
            <rect
              key={`bar-${point.date}`}
              x={point.x - barWidth / 2}
              y={top + chartHeight - barHeight}
              width={barWidth}
              height={barHeight}
              rx="1"
              className="fill-brand-500/20"
            >
              <title>{`${formatDay(point.date)}: ${point.scans} scans`}</title>
            </rect>
          );
        })}
        {area ? <path d={area} fill={`url(#${gradientId})`} /> : null}
        {line ? (
          <polyline
            points={line}
            fill="none"
            className="stroke-brand-500"
            strokeWidth="2.5"
            strokeLinejoin="round"
            strokeLinecap="round"
          />
        ) : null}
        {showDots ? points.map((point) => (
          <circle key={`dot-${point.date}`} cx={point.x} cy={point.y} r="3" className="fill-surface stroke-brand-500" strokeWidth="2">
            <title>{`${formatDay(point.date)}: ${point.findings} findings, ${point.scans} scans`}</title>
          </circle>
        )) : null}
        {labelIndexes.map((index) => {
          const point = points[index];
          return (
            <text
              key={`label-${index}`}
              x={point.x}
              y={height - 6}
              textAnchor={index === 0 ? 'start' : index === data.length - 1 ? 'end' : 'middle'}
              className="fill-muted text-[10px]"
            >
              {new Intl.DateTimeFormat('en-GB', { day: '2-digit', month: 'short' }).format(new Date(point.date))}
            </text>
          );
        })}
        <text x={left} y={top + 4} className="fill-muted text-[10px]">
          {maxFindings} max
        </text>
      </svg>
    </figure>
  );
}

export function SeveritySplit({
  counts,
  compact = false,
}: {
  counts: Record<Severity, number>;
  compact?: boolean;
}) {
  const order: Severity[] = ['critical', 'high', 'medium', 'low', 'info'];
  const total = order.reduce((sum, severity) => sum + counts[severity], 0);
  return (
    <div>
      <div className={cn('flex overflow-hidden rounded-full bg-surface-soft', compact ? 'h-1.5' : 'h-2')}>
        {total === 0 ? <span className="h-full w-full bg-posture-good-from/50" /> : null}
        {order.map((severity) =>
          counts[severity] ? (
            <span
              key={severity}
              className={severityColors[severity]}
              style={{ width: `${(counts[severity] / total) * 100}%` }}
              title={`${severity}: ${counts[severity]}`}
            />
          ) : null,
        )}
      </div>
      {!compact ? (
        <div className="mt-2.5 flex flex-wrap gap-x-4 gap-y-1.5">
          {order.map((severity) => (
            <span key={severity} className="inline-flex items-center gap-1.5 text-[0.66rem] text-muted">
              <span className={cn('h-1.5 w-1.5 rounded-full', severityColors[severity])} />
              <span className="capitalize">{severity}</span>
              <span className="font-semibold text-ink">{counts[severity]}</span>
            </span>
          ))}
        </div>
      ) : null}
    </div>
  );
}

export function PostureGauge({ score, grade, label }: { score: number | null; grade: string; label: string }) {
  const radius = 31;
  const circumference = 2 * Math.PI * radius;
  const value = score ?? 0;
  const dash = (value / 100) * circumference;
  return (
    <div className="flex items-center gap-3.5">
      <div className="relative h-[76px] w-[76px] shrink-0">
        <svg viewBox="0 0 76 76" className="h-full w-full -rotate-90">
          <circle cx="38" cy="38" r={radius} fill="none" strokeWidth="6" className="stroke-surface-soft" />
          <circle
            cx="38"
            cy="38"
            r={radius}
            fill="none"
            strokeWidth="6"
            strokeLinecap="round"
            strokeDasharray={`${dash} ${circumference - dash}`}
            className={gaugeColors[grade] ?? 'text-brand-500'}
            stroke="currentColor"
          />
        </svg>
        <div className="absolute inset-0 flex flex-col items-center justify-center">
          <span className="font-display text-xl font-bold leading-none text-ink">{score ?? '—'}</span>
          <span className="mt-0.5 text-[0.55rem] font-bold tracking-[0.04em] text-muted">{grade}</span>
        </div>
      </div>
      <div>
        <p className="text-[0.8rem] font-bold text-ink">{label}</p>
        <p className="mt-1 max-w-[180px] text-[0.66rem] leading-5 text-muted">
          Based on active findings on the latest scan of each target.
        </p>
      </div>
    </div>
  );
}

/* ------------------------------------------------------------------ */
/* Posture ring                                                        */
/* ------------------------------------------------------------------ */

const postureTone: Record<string, string> = {
  A: 'var(--posture-good-from)',
  B: 'var(--posture-good-from)',
  C: 'var(--posture-fair-from)',
  D: 'var(--posture-poor-from)',
  F: 'var(--posture-bad-from)',
  '—': 'var(--line-strong)',
};

export function PostureRing({
  score,
  grade,
  label,
  size = 168,
}: {
  score: number | null;
  grade: string;
  label: string;
  size?: number;
}) {
  const gradientId = useId().replace(/:/g, '');
  const radius = 62;
  const circumference = 2 * Math.PI * radius;
  const value = score ?? 0;
  const dash = (value / 100) * circumference;
  const tone = postureTone[grade] ?? 'var(--brand-500)';

  return (
    <div className="relative shrink-0" style={{ width: size, height: size }}>
      <svg viewBox="0 0 160 160" className="h-full w-full -rotate-90" role="img" aria-label={`Security posture ${score ?? 'unknown'} out of 100, grade ${grade}`}>
        <defs>
          <linearGradient id={gradientId} x1="0" y1="0" x2="1" y2="1">
            <stop offset="0%" stopColor={tone} stopOpacity="0.55" />
            <stop offset="55%" stopColor={tone} />
            <stop offset="100%" stopColor="var(--brand-300)" />
          </linearGradient>
        </defs>
        <circle cx="80" cy="80" r={radius} fill="none" strokeWidth="10" className="stroke-surface-soft" />
        <circle
          cx="80"
          cy="80"
          r={radius}
          fill="none"
          strokeWidth="10"
          strokeLinecap="round"
          stroke={`url(#${gradientId})`}
          strokeDasharray={`${dash} ${circumference - dash}`}
          style={{ filter: `drop-shadow(0 0 8px ${tone})` }}
        />
        {Array.from({ length: 36 }).map((_, index) => {
          const angle = (index / 36) * Math.PI * 2;
          const outer = 74;
          const inner = index % 3 === 0 ? 68 : 71;
          return (
            <line
              key={index}
              x1={80 + Math.cos(angle) * inner}
              y1={80 + Math.sin(angle) * inner}
              x2={80 + Math.cos(angle) * outer}
              y2={80 + Math.sin(angle) * outer}
              className="stroke-line"
              strokeWidth="1"
              opacity={0.7}
            />
          );
        })}
      </svg>
      <div className="absolute inset-0 flex flex-col items-center justify-center text-center">
        <span className="metric-value text-[2.15rem] font-semibold leading-none text-ink">{score ?? '—'}</span>
        <span className="mt-1 text-[0.62rem] font-bold uppercase tracking-[0.18em] text-muted">Grade {grade}</span>
        <span className="mt-1 text-[0.7rem] font-medium text-brand-700 dark:text-brand-300">{label}</span>
      </div>
    </div>
  );
}

/* ------------------------------------------------------------------ */
/* Severity donut                                                      */
/* ------------------------------------------------------------------ */

const donutColors: Record<Severity, string> = {
  critical: 'var(--severity-critical)',
  high: 'var(--severity-high)',
  medium: 'var(--severity-medium)',
  low: 'var(--severity-low)',
  info: 'var(--severity-info)',
};

export function SeverityDonut({ counts }: { counts: Record<Severity, number> }) {
  const order: Severity[] = ['critical', 'high', 'medium', 'low', 'info'];
  const total = order.reduce((sum, severity) => sum + counts[severity], 0);
  const radius = 42;
  const circumference = 2 * Math.PI * radius;
  let offset = 0;

  return (
    <div className="flex flex-col items-center gap-5 sm:flex-row sm:items-center">
      <div className="relative h-[132px] w-[132px] shrink-0">
        <svg viewBox="0 0 120 120" className="h-full w-full -rotate-90" role="img" aria-label={`${total} active findings by severity`}>
          <circle cx="60" cy="60" r={radius} fill="none" strokeWidth="12" className="stroke-surface-soft" />
          {order.map((severity) => {
            const count = counts[severity];
            if (!count) return null;
            const length = (count / total) * circumference;
            const dash = `${Math.max(0, length - 2)} ${circumference - Math.max(0, length - 2)}`;
            const element = (
              <circle
                key={severity}
                cx="60"
                cy="60"
                r={radius}
                fill="none"
                strokeWidth="12"
                strokeLinecap="round"
                stroke={donutColors[severity]}
                strokeDasharray={dash}
                strokeDashoffset={-offset}
              />
            );
            offset += length;
            return element;
          })}
        </svg>
        <div className="absolute inset-0 flex flex-col items-center justify-center">
          <span className="metric-value text-[1.7rem] font-semibold leading-none text-ink">{total}</span>
          <span className="mt-1 text-[0.58rem] font-bold uppercase tracking-[0.16em] text-muted">Active</span>
        </div>
      </div>
      <div className="grid w-full grid-cols-2 gap-x-5 gap-y-2 sm:grid-cols-1">
        {order.map((severity) => (
          <div key={severity} className="flex items-center justify-between gap-3 text-[0.74rem]">
            <span className="inline-flex items-center gap-2 capitalize text-muted">
              <span className="h-2 w-2 rounded-full" style={{ background: donutColors[severity] }} />
              {severity}
            </span>
            <span className="font-mono font-semibold tabular-nums text-ink">{counts[severity]}</span>
          </div>
        ))}
      </div>
    </div>
  );
}

/* ------------------------------------------------------------------ */
/* Module coverage                                                     */
/* ------------------------------------------------------------------ */

export function ModuleCoverage({ modules }: { modules: ModuleInsight[] }) {
  const visible = [...modules].sort((a, b) => b.checks - a.checks).slice(0, 6);
  if (!visible.length) {
    return <p className="px-5 py-8 text-center text-[0.8rem] text-muted">No module coverage yet.</p>;
  }
  return (
    <div className="space-y-3.5 px-5 py-4">
      {visible.map((module) => (
        <div key={module.module}>
          <div className="flex items-center justify-between gap-3">
            <span className="truncate text-[0.78rem] font-medium text-ink">{module.module_name}</span>
            <span className="shrink-0 font-mono text-[0.7rem] tabular-nums text-muted">
              {module.pass_rate}% · {module.checks} checks
            </span>
          </div>
          <div className="mt-1.5 h-1.5 overflow-hidden rounded-full bg-surface-soft">
            <div
              className={cn(
                'h-full rounded-full transition-[width] duration-700',
                module.severity === 'critical'
                  ? 'bg-severity-critical'
                  : module.severity === 'high'
                    ? 'bg-severity-high'
                    : module.severity === 'medium'
                      ? 'bg-severity-medium'
                      : 'bg-gradient-to-r from-brand-400 to-brand-600',
              )}
              style={{ width: `${Math.max(3, module.pass_rate)}%` }}
            />
          </div>
        </div>
      ))}
    </div>
  );
}

/* ------------------------------------------------------------------ */
/* Activity heatmap                                                    */
/* ------------------------------------------------------------------ */

export function ActivityHeatmap({ data }: { data: TrendPoint[] }) {
  const recent = data.slice(-35);
  const max = Math.max(1, ...recent.map((point) => point.scans + point.findings));
  const level = (value: number) => {
    const ratio = value / max;
    if (ratio === 0) return 'bg-surface-soft';
    if (ratio < 0.25) return 'bg-brand-500/25';
    if (ratio < 0.5) return 'bg-brand-500/45';
    if (ratio < 0.75) return 'bg-brand-500/70';
    return 'bg-brand-500';
  };
  return (
    <div className="px-5 py-4">
      <div className="grid grid-cols-7 gap-1.5" role="img" aria-label="Scan activity heatmap for the last five weeks">
        {recent.map((point) => (
          <span
            key={point.date}
            className={cn('aspect-square rounded-[4px] transition-transform hover:scale-110', level(point.scans + point.findings))}
            title={`${formatDay(point.date)}: ${point.scans} scans, ${point.findings} findings`}
          />
        ))}
      </div>
      <div className="mt-3 flex items-center justify-between text-[0.65rem] text-muted">
        <span>35 days</span>
        <span className="inline-flex items-center gap-1.5">
          Less
          <span className="h-2.5 w-2.5 rounded-[3px] bg-surface-soft" />
          <span className="h-2.5 w-2.5 rounded-[3px] bg-brand-500/25" />
          <span className="h-2.5 w-2.5 rounded-[3px] bg-brand-500/45" />
          <span className="h-2.5 w-2.5 rounded-[3px] bg-brand-500/70" />
          <span className="h-2.5 w-2.5 rounded-[3px] bg-brand-500" />
          More
        </span>
      </div>
    </div>
  );
}
