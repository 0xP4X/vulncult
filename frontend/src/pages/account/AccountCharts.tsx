import { useState } from 'react';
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

function count(n: number, word: string) {
  return `${n.toLocaleString()} ${word}${n === 1 ? '' : 's'}`;
}

export function TrendChart({ data }: { data: TrendPoint[] }) {
  const series = downsampleDaily(data);
  const [hover, setHover] = useState<number | null>(null);
  const width = 640;
  const height = 196;
  const top = 14;
  const baseline = 150;
  const chartHeight = baseline - top;
  const n = Math.max(series.length, 1);
  const slot = width / n;
  const barWidth = Math.max(2, Math.min(14, slot * 0.58));
  const maxFindings = Math.max(1, ...series.map((point) => point.findings));
  const totals = data.reduce(
    (result, point) => ({ scans: result.scans + point.scans, findings: result.findings + point.findings }),
    { scans: 0, findings: 0 },
  );
  const fmt = new Intl.DateTimeFormat('en-GB', { day: '2-digit', month: 'short' });
  const labelIndexes = series.length ? Array.from(new Set([0, Math.floor((series.length - 1) / 2), series.length - 1])) : [];
  const active = hover !== null ? series[hover] : null;

  return (
    <figure className="relative">
      <div className="mb-3 flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-4 text-[0.7rem] font-medium text-muted">
          <span className="inline-flex items-center gap-1.5">
            <span className="h-2.5 w-1.5 rounded-[1px] bg-brand-500" />
            Findings
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="size-1.5 rounded-full bg-brand-300" />
            Scans
          </span>
        </div>
        <p className="text-[0.7rem] tabular-nums text-muted" aria-live="polite">
          {active
            ? `${fmt.format(new Date(active.date))}: ${count(active.findings, 'finding')}, ${count(active.scans, 'scan')}`
            : `${count(totals.findings, 'finding')}, ${count(totals.scans, 'scan')}`}
        </p>
      </div>
      <svg
        viewBox={`0 0 ${width} ${height}`}
        className="h-[176px] w-full sm:h-[196px]"
        aria-hidden="true"
        onMouseLeave={() => setHover(null)}
      >
        {[0, 0.5].map((fraction) => (
          <line
            key={fraction}
            x1={0}
            x2={width}
            y1={top + chartHeight * fraction}
            y2={top + chartHeight * fraction}
            className="stroke-line"
            strokeDasharray="3 5"
          />
        ))}
        <line x1={0} x2={width} y1={baseline} y2={baseline} className="stroke-line-strong" />
        <text x={2} y={top - 3} className="fill-muted text-[10px]">
          {maxFindings}
        </text>
        {series.map((point, i) => {
          const cx = slot * i + slot / 2;
          const h = point.findings ? Math.max(3, (point.findings / maxFindings) * chartHeight) : 0;
          const on = hover === i;
          return (
            <g key={point.date} onMouseEnter={() => setHover(i)}>
              <rect x={slot * i} y={top} width={slot} height={height - top} fill={on ? 'var(--surface-soft)' : 'transparent'} />
              {h ? (
                <rect
                  x={cx - barWidth / 2}
                  y={baseline - h}
                  width={barWidth}
                  height={h}
                  rx="1.5"
                  className={on ? 'fill-brand-600' : 'fill-brand-500'}
                />
              ) : (
                <line x1={cx - barWidth / 2} x2={cx + barWidth / 2} y1={baseline} y2={baseline} className="stroke-line-strong" strokeWidth="2" />
              )}
              {Array.from({ length: Math.min(point.scans, 3) }).map((_, k) => (
                <circle key={k} cx={cx} cy={baseline + 8 + k * 6} r="2" className="fill-brand-300" />
              ))}
              {point.scans > 3 ? (
                <text x={cx} y={baseline + 30} textAnchor="middle" className="fill-muted text-[8px]">
                  {point.scans}
                </text>
              ) : null}
            </g>
          );
        })}
        {labelIndexes.map((i) => (
          <text
            key={`l-${i}`}
            x={slot * i + slot / 2}
            y={height - 4}
            textAnchor={i === 0 ? 'start' : i === series.length - 1 ? 'end' : 'middle'}
            className="fill-muted text-[10px]"
          >
            {fmt.format(new Date(series[i].date))}
          </text>
        ))}
      </svg>
      <table className="sr-only">
        <caption>Findings and scans per day</caption>
        <thead>
          <tr>
            <th>Day</th>
            <th>Findings</th>
            <th>Scans</th>
          </tr>
        </thead>
        <tbody>
          {series
            .filter((point) => point.findings || point.scans)
            .map((point) => (
              <tr key={point.date}>
                <td>{formatDay(point.date)}</td>
                <td>{point.findings}</td>
                <td>{point.scans}</td>
              </tr>
            ))}
        </tbody>
      </table>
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
