import { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import type { RunListItem } from '../../lib/types';
import { formatDate, targetHostname } from '../../lib/utils';
import { riskColor } from './RiskMark';

/**
 * Every saved report on one time axis: position is when it ran, colour is
 * its risk, size is how many findings it had. Hover for detail, click to open.
 */
export function ReportTimeline({ reports }: { reports: RunListItem[] }) {
  const navigate = useNavigate();
  const [hover, setHover] = useState<RunListItem | null>(null);
  const sorted = [...reports].sort((a, b) => Date.parse(a.created_at) - Date.parse(b.created_at));
  if (sorted.length < 2) return null;
  const first = Date.parse(sorted[0].created_at);
  const last = Date.parse(sorted[sorted.length - 1].created_at);
  const span = Math.max(last - first, 1);
  const maxFindings = Math.max(1, ...sorted.map((r) => r.findings ?? 0));
  const W = 640;
  const H = 70;
  const pad = 14;
  const fmt = new Intl.DateTimeFormat('en-GB', { day: '2-digit', month: 'short' });

  return (
    <div>
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <p className="text-[0.85rem] font-semibold text-ink">Risk over time</p>
        <p className="text-[0.75rem] text-muted" aria-live="polite">
          {hover
            ? `${targetHostname(hover.target)}, ${formatDate(hover.created_at)}: ${hover.findings ?? 0} findings, ${hover.risk ?? 'no'} risk`
            : `${sorted.length} reports, larger dots had more findings`}
        </p>
      </div>
      <svg viewBox={`0 0 ${W} ${H}`} className="mt-2 block h-[70px] w-full" role="img" aria-label={`${sorted.length} reports from ${fmt.format(first)} to ${fmt.format(last)}`}>
        <line x1={pad} x2={W - pad} y1={H / 2} y2={H / 2} stroke="var(--line-strong)" />
        {sorted.map((report) => {
          const x = pad + ((Date.parse(report.created_at) - first) / span) * (W - pad * 2);
          const r = 4 + ((report.findings ?? 0) / maxFindings) * 7;
          const color = riskColor(report.risk);
          const active = hover?.id === report.id;
          return (
            <circle
              key={report.id}
              cx={x}
              cy={H / 2}
              r={active ? r + 2 : r}
              fill={`color-mix(in srgb, ${color} 30%, var(--surface))`}
              stroke={color}
              strokeWidth="1.5"
              className="cursor-pointer transition-[r]"
              onMouseEnter={() => setHover(report)}
              onMouseLeave={() => setHover(null)}
              onClick={() => navigate(`/runs/${report.id}`)}
            />
          );
        })}
        <text x={pad} y={H - 2} fontSize="10" fill="var(--muted)">
          {fmt.format(first)}
        </text>
        <text x={W - pad} y={H - 2} fontSize="10" textAnchor="end" fill="var(--muted)">
          {fmt.format(last)}
        </text>
      </svg>
    </div>
  );
}
