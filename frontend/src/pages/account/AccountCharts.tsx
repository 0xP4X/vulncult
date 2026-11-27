import { useId } from 'react';
import type { Severity, TrendPoint } from '../../lib/types';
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
