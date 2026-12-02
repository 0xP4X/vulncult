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

const bands = [
  { from: 0, to: 40, color: 'var(--posture-bad-from)' },
  { from: 40, to: 60, color: 'var(--posture-poor-from)' },
  { from: 60, to: 75, color: 'var(--posture-fair-from)' },
  { from: 75, to: 100, color: 'var(--posture-good-from)' },
];

/**
 * Posture dial: a 270° arc with faint grade bands, tick marks every 10
 * points and the score drawn as a sweep that settles once on load.
 */
export function PostureDial({ score, grade, label }: { score: number | null; grade: string; label: string }) {
  const size = 168;
  const c = size / 2;
  const r = 66;
  const start = 135; // degrees, measured clockwise from +x
  const sweep = 270;
  const polar = (deg: number, radius: number) => {
    const rad = (deg * Math.PI) / 180;
    return [c + radius * Math.cos(rad), c + radius * Math.sin(rad)] as const;
  };
  const arc = (from: number, to: number, radius: number) => {
    const [x1, y1] = polar(start + (from / 100) * sweep, radius);
    const [x2, y2] = polar(start + (to / 100) * sweep, radius);
    const large = ((to - from) / 100) * sweep > 180 ? 1 : 0;
    return `M ${x1.toFixed(2)} ${y1.toFixed(2)} A ${radius} ${radius} 0 ${large} 1 ${x2.toFixed(2)} ${y2.toFixed(2)}`;
  };
  const value = Math.max(0, Math.min(100, score ?? 0));
  const length = (sweep / 360) * 2 * Math.PI * r;
  const color = bands.find((band) => value <= band.to)?.color ?? 'var(--posture-good-from)';
  const [mx, my] = polar(start + (value / 100) * sweep, r);

  return (
    <div className="relative mx-auto w-[168px]" role="img" aria-label={`Security posture ${score ?? 'not available'}${grade ? `, grade ${grade}` : ''}, ${label}`}>
      <svg viewBox={`0 0 ${size} ${size}`} className="block w-full" aria-hidden="true">
        {bands.map((band) => (
          <path key={band.from} d={arc(band.from, band.to, r + 11)} stroke={band.color} strokeOpacity="0.35" strokeWidth="3" fill="none" />
        ))}
        {Array.from({ length: 11 }, (_, i) => {
          const [x1, y1] = polar(start + (i / 10) * sweep, r - 12);
          const [x2, y2] = polar(start + (i / 10) * sweep, r - (i % 5 === 0 ? 18 : 15));
          return <line key={i} x1={x1} y1={y1} x2={x2} y2={y2} stroke="var(--line-strong)" strokeWidth="1" />;
        })}
        <path d={arc(0, 100, r)} stroke="var(--surface-soft)" strokeWidth="9" strokeLinecap="round" fill="none" />
        {score !== null ? (
          <>
            <path
              d={arc(0, 100, r)}
              stroke={color}
              strokeWidth="9"
              strokeLinecap="round"
              fill="none"
              strokeDasharray={`${length} ${length}`}
              strokeDashoffset={length * (1 - value / 100)}
              className="posture-sweep"
              style={{ ['--sweep-from' as string]: `${length}px` }}
            />
            <circle cx={mx} cy={my} r="6.5" fill="var(--surface)" stroke={color} strokeWidth="2.5" className="posture-marker" />
          </>
        ) : null}
      </svg>
      <div className="absolute inset-0 flex flex-col items-center justify-center pt-1">
        <span className="font-display text-[2.35rem] font-semibold leading-none tabular-nums text-ink">{score ?? '—'}</span>
        <span className="mt-1 text-[0.72rem] font-medium text-muted">
          {grade ? `Grade ${grade}` : 'No score yet'}
        </span>
      </div>
    </div>
  );
}
