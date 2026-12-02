import { cn } from '../../lib/utils';

export type RingNodeState = 'idle' | 'probing' | 'done';

export interface RingNode {
  key: string;
  /** Short label drawn inside the node when there is room (≤ 12 nodes). */
  short?: string;
  state: RingNodeState;
  /** Stroke colour once done; defaults to the pass colour. */
  color?: string;
  /** Mark drawn inside a done node. */
  mark?: 'check' | 'alert' | 'none';
}

const C = 170;
const R = 128;
const HOST_R = 38;

/**
 * The module ring used by the homepage illustration and the live scan view:
 * a target host in the centre, one node per module, a probe line drawn from
 * the host to each node as it is checked. Pure SVG; animation lives in CSS
 * (.module-ring rules in index.css) and respects reduced motion.
 */
export function ModuleRing({ nodes, className }: { nodes: RingNode[]; className?: string }) {
  const dense = nodes.length > 12;
  const nodeR = dense ? Math.max(5, Math.min(9, 360 / nodes.length)) : 15;

  const positions = nodes.map((_, i) => {
    const angle = (i / Math.max(nodes.length, 1)) * Math.PI * 2 - Math.PI / 2;
    return { x: C + R * Math.cos(angle), y: C + R * Math.sin(angle), angle };
  });

  return (
    <svg viewBox="0 0 340 340" className={cn('module-ring block w-full', className)} aria-hidden="true">
      <defs>
        <radialGradient id="mr-glow" cx="50%" cy="50%" r="50%">
          <stop offset="0%" stopColor="var(--brand-400)" stopOpacity="0.16" />
          <stop offset="100%" stopColor="var(--brand-400)" stopOpacity="0" />
        </radialGradient>
      </defs>

      <circle cx={C} cy={C} r={R + 30} fill="none" stroke="var(--line)" strokeDasharray="2 5" />
      <circle cx={C} cy={C} r={R} fill="none" stroke="var(--line)" />
      <circle cx={C} cy={C} r={R - 52} fill="none" stroke="var(--line)" strokeDasharray="2 5" />
      <circle cx={C} cy={C} r={R + 10} fill="url(#mr-glow)" />

      {nodes.map((node, i) => {
        const { x, y, angle } = positions[i];
        const x1 = C + HOST_R * Math.cos(angle);
        const y1 = C + HOST_R * Math.sin(angle);
        const x2 = x - nodeR * Math.cos(angle);
        const y2 = y - nodeR * Math.sin(angle);
        const len = Math.hypot(x2 - x1, y2 - y1);
        const color = node.color ?? 'var(--status-pass)';
        return (
          <line
            key={`p-${node.key}`}
            x1={x1}
            y1={y1}
            x2={x2}
            y2={y2}
            strokeDasharray={len}
            strokeDashoffset={node.state === 'idle' ? len : 0}
            className={cn('mr-probe', `mr-probe-${node.state}`)}
            stroke={node.state === 'done' ? color : 'var(--brand-400)'}
            strokeOpacity={node.state === 'done' ? 0.55 : 1}
          />
        );
      })}

      <circle cx={C} cy={C} r={HOST_R} fill="var(--surface)" stroke="var(--brand-500)" strokeWidth="1.5" />
      <circle cx={C} cy={C} r={HOST_R - 6} fill="none" stroke="var(--brand-200)" strokeDasharray="1 3" className="mr-host-ring" />
      <path
        d={`M${C - 12} ${C - 9}h24v18h-24z M${C - 12} ${C - 3}h24 M${C - 8} ${C - 6}h1 M${C - 5} ${C - 6}h1`}
        fill="none"
        stroke="var(--brand-500)"
        strokeWidth="1.5"
        strokeLinecap="round"
        strokeLinejoin="round"
      />

      {nodes.map((node, i) => {
        const { x, y } = positions[i];
        const color =
          node.state === 'done' ? node.color ?? 'var(--status-pass)' : node.state === 'probing' ? 'var(--brand-500)' : 'var(--line-strong)';
        return (
          <g key={node.key}>
            {node.state === 'probing' ? (
              <circle cx={x} cy={y} r={nodeR} fill="none" stroke="var(--brand-400)" className="mr-pulse" />
            ) : null}
            <circle
              cx={x}
              cy={y}
              r={nodeR}
              fill={node.state === 'done' ? `color-mix(in srgb, ${color} 14%, var(--surface))` : 'var(--surface)'}
              stroke={color}
              strokeWidth={node.state === 'idle' ? 1 : 1.5}
              className="mr-node"
            />
            {!dense && node.state === 'done' && node.mark !== 'none' ? (
              node.mark === 'alert' ? (
                <g className="mr-mark" stroke={color} strokeWidth="2" strokeLinecap="round">
                  <path d={`M${x} ${y - 6}v6.5`} />
                  <path d={`M${x} ${y + 5}v0.5`} />
                </g>
              ) : (
                <path
                  d={`M${x - 5} ${y}l3.5 3.5l6.5 -7`}
                  fill="none"
                  stroke={color}
                  strokeWidth="1.75"
                  strokeLinecap="round"
                  strokeLinejoin="round"
                  className="mr-mark"
                />
              )
            ) : null}
            {!dense && node.state !== 'done' && node.short ? (
              <text
                x={x}
                y={y + 3}
                textAnchor="middle"
                className="font-mono"
                fontSize="7.5"
                fill={node.state === 'probing' ? 'var(--brand-500)' : 'var(--muted)'}
              >
                {node.short}
              </text>
            ) : null}
          </g>
        );
      })}
    </svg>
  );
}
