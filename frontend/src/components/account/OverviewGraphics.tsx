import { useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import type { AccountTarget, ActivityItem, ModuleInsight, Severity } from '../../lib/types';
import { cn, formatRelative } from '../../lib/utils';

const riskColor: Record<Severity, string> = {
  critical: 'var(--severity-critical)',
  high: 'var(--severity-high)',
  medium: 'var(--severity-medium)',
  low: 'var(--severity-low)',
  info: 'var(--status-pass)',
};

const riskLabel: Record<Severity, string> = {
  critical: 'Critical risk',
  high: 'High risk',
  medium: 'Medium risk',
  low: 'Low risk',
  info: 'No significant risk',
};

/**
 * Attack surface: the workspace at the centre, every tracked target on a
 * ring around it, coloured by its worst open finding and sized by how many
 * findings it has. Hover or focus a node for detail; click opens Assets.
 */
export function AttackSurfaceMap({ targets }: { targets: AccountTarget[] }) {
  const navigate = useNavigate();
  const [active, setActive] = useState<number | null>(null);
  const size = 300;
  const c = size / 2;
  const R = 104;
  const maxFindings = Math.max(1, ...targets.map((t) => t.findings));
  const shown = targets.slice(0, 16);
  const nodes = shown.map((target, i) => {
    const angle = (i / Math.max(shown.length, 1)) * Math.PI * 2 - Math.PI / 2;
    const radius = 7 + (target.findings / maxFindings) * 8;
    return { target, x: c + R * Math.cos(angle), y: c + R * Math.sin(angle), angle, radius };
  });
  const focus = active !== null ? nodes[active]?.target : null;
  const labelled = shown.length <= 6;

  return (
    <div className="grid items-center gap-4 sm:grid-cols-[minmax(0,1fr)_12rem]">
      <svg viewBox={`0 0 ${size} ${size}`} className="mx-auto block w-full min-w-[240px] max-w-[300px] overflow-visible" role="group" aria-label="Tracked targets by risk">
        <circle cx={c} cy={c} r={R + 34} fill="none" stroke="var(--line)" strokeDasharray="2 6" />
        <circle cx={c} cy={c} r={R} fill="none" stroke="var(--line)" />
        <circle cx={c} cy={c} r={R - 46} fill="none" stroke="var(--line)" strokeDasharray="2 6" />
        {nodes.map((node, i) => (
          <line
            key={`l-${node.target.host}`}
            x1={c + 30 * Math.cos(node.angle)}
            y1={c + 30 * Math.sin(node.angle)}
            x2={node.x - node.radius * Math.cos(node.angle)}
            y2={node.y - node.radius * Math.sin(node.angle)}
            stroke={riskColor[node.target.risk]}
            strokeOpacity={active === null || active === i ? 0.5 : 0.15}
            strokeWidth={active === i ? 2 : 1.25}
          />
        ))}
        <circle cx={c} cy={c} r="30" fill="var(--surface)" stroke="var(--brand-500)" strokeWidth="1.5" />
        <circle cx={c} cy={c} r="23" fill="none" stroke="var(--brand-200)" strokeDasharray="1 3" className="mr-host-ring" />
        <text x={c} y={c - 2} textAnchor="middle" fontSize="15" fontWeight="600" fill="var(--ink)">
          {targets.length}
        </text>
        <text x={c} y={c + 11} textAnchor="middle" fontSize="10" fill="var(--muted)">
          {targets.length === 1 ? 'target' : 'targets'}
        </text>
        {nodes.map((node, i) => {
          const color = riskColor[node.target.risk];
          const lx = c + (R + 22) * Math.cos(node.angle);
          const ly = c + (R + 22) * Math.sin(node.angle);
          return (
            <g
              key={node.target.host}
              tabIndex={0}
              role="link"
              aria-label={`${node.target.host}: ${riskLabel[node.target.risk]}, ${node.target.findings} findings`}
              className="cursor-pointer outline-none"
              onMouseEnter={() => setActive(i)}
              onMouseLeave={() => setActive(null)}
              onFocus={() => setActive(i)}
              onBlur={() => setActive(null)}
              onClick={() => navigate(`/account/assets?q=${encodeURIComponent(node.target.host)}`)}
              onKeyDown={(event) => {
                if (event.key === 'Enter') navigate(`/account/assets?q=${encodeURIComponent(node.target.host)}`);
              }}
            >
              {active === i ? <circle cx={node.x} cy={node.y} r={node.radius + 5} fill="none" stroke={color} strokeOpacity="0.4" /> : null}
              <circle
                cx={node.x}
                cy={node.y}
                r={node.radius}
                fill={`color-mix(in srgb, ${color} 18%, var(--surface))`}
                stroke={color}
                strokeWidth="1.75"
              />
              {node.target.findings ? (
                <text x={node.x} y={node.y + 3} textAnchor="middle" fontSize="10" fontWeight="600" fill="var(--ink)">
                  {node.target.findings}
                </text>
              ) : null}
              {labelled ? (
                <text
                  x={lx}
                  y={ly + 3}
                  textAnchor={Math.abs(Math.cos(node.angle)) < 0.3 ? 'middle' : Math.cos(node.angle) > 0 ? 'start' : 'end'}
                  fontSize="11.5"
                  className="font-mono"
                  fill="var(--muted-strong)"
                >
                  {node.target.host.length > 16 ? `${node.target.host.slice(0, 15)}…` : node.target.host}
                </text>
              ) : null}
            </g>
          );
        })}
      </svg>

      <div className="min-h-[7.5rem] text-[0.78rem]" aria-live="polite">
        {focus ? (
          <div>
            <p className="truncate font-mono text-[0.8rem] font-medium text-ink">{focus.host}</p>
            <p className="mt-1 font-semibold" style={{ color: riskColor[focus.risk] }}>
              {riskLabel[focus.risk]}
            </p>
            <dl className="mt-2 space-y-1 text-muted">
              <div className="flex justify-between gap-2">
                <dt>Findings</dt>
                <dd className="font-medium text-ink">{focus.findings}</dd>
              </div>
              <div className="flex justify-between gap-2">
                <dt>Scans</dt>
                <dd className="font-medium text-ink">{focus.scans}</dd>
              </div>
              <div className="flex justify-between gap-2">
                <dt>Last scan</dt>
                <dd className="font-medium text-ink">{formatRelative(focus.last_scan)}</dd>
              </div>
            </dl>
          </div>
        ) : (
          <div>
            <p className="font-medium text-ink">Risk by target</p>
            <ul className="mt-2 space-y-1.5 text-muted">
              {(['critical', 'high', 'medium', 'low', 'info'] as Severity[]).map((risk) => {
                const count = targets.filter((t) => t.risk === risk).length;
                return count ? (
                  <li key={risk} className="flex items-center gap-2">
                    <span className="size-2 rounded-full" style={{ background: riskColor[risk] }} />
                    <span className="flex-1">{riskLabel[risk]}</span>
                    <span className="font-medium text-ink">{count}</span>
                  </li>
                ) : null;
              })}
            </ul>
            <p className="mt-3 text-[0.72rem] text-muted">Hover a target for detail. Larger nodes have more findings.</p>
          </div>
        )}
      </div>
    </div>
  );
}

/** Weakest modules first: pass rate as a bar, findings as a count. */
export function ModuleHealth({ modules, limit = 6 }: { modules: ModuleInsight[]; limit?: number }) {
  const rows = [...modules].sort((a, b) => a.pass_rate - b.pass_rate || b.findings - a.findings).slice(0, limit);
  return (
    <ul className="space-y-3">
      {rows.map((module) => {
        const rate = Math.round(module.pass_rate);
        const tone = rate >= 90 ? 'var(--status-pass)' : rate >= 60 ? 'var(--severity-medium)' : 'var(--severity-high)';
        return (
          <li key={module.module}>
            <div className="flex items-baseline justify-between gap-3 text-[0.78rem]">
              <span className="truncate font-medium text-ink">{module.module_name}</span>
              <span className="shrink-0 tabular-nums text-muted">
                {module.findings ? `${module.findings} finding${module.findings === 1 ? '' : 's'}, ` : ''}
                <span className="font-medium text-ink">{rate}%</span> passed
              </span>
            </div>
            <div className="mt-1.5 h-1.5 overflow-hidden rounded-full bg-surface-soft">
              <div className="h-full rounded-full" style={{ width: `${Math.max(2, rate)}%`, background: tone }} />
            </div>
          </li>
        );
      })}
    </ul>
  );
}

const activityTone: Record<ActivityItem['type'], string> = {
  scan: 'var(--brand-500)',
  billing: 'var(--status-pass)',
  api_key: 'var(--severity-medium)',
};

/** Recent workspace events on a thin timeline. */
export function ActivityTimeline({ items }: { items: ActivityItem[] }) {
  return (
    <ol className="relative ml-1.5 border-l border-line">
      {items.map((item) => (
        <li key={item.id} className="relative pb-4 pl-5 last:pb-0">
          <span
            className="absolute -left-[5px] top-1.5 size-2.5 rounded-full border-2 border-[var(--surface)]"
            style={{ background: activityTone[item.type] }}
            aria-hidden="true"
          />
          <Link to={item.href} className={cn('group block')}>
            <p className="text-[0.8rem] font-medium text-ink group-hover:text-brand-600 dark:group-hover:text-brand-300">{item.title}</p>
            <p className="mt-0.5 text-[0.74rem] text-muted">
              {item.detail ? `${item.detail}, ` : ''}
              {formatRelative(item.at)}
            </p>
          </Link>
        </li>
      ))}
    </ol>
  );
}
