const markColor: Record<string, string> = {
  critical: 'var(--severity-critical)',
  high: 'var(--severity-high)',
  medium: 'var(--severity-medium)',
  low: 'var(--severity-low)',
  info: 'var(--status-pass)',
};

export function riskColor(risk?: string | null) {
  return (risk && markColor[risk]) || 'var(--line-strong)';
}

/** A small target glyph ringed in a risk colour. Used for assets, reports and targets. */
export function RiskMark({ risk, size = 36 }: { risk?: string | null; size?: number }) {
  const color = riskColor(risk);
  return (
    <svg viewBox="0 0 36 36" width={size} height={size} className="shrink-0" aria-hidden="true">
      <circle cx="18" cy="18" r="16" fill={`color-mix(in srgb, ${color} 12%, var(--surface))`} stroke={color} strokeWidth="1.5" />
      <circle cx="18" cy="18" r="9" fill="none" stroke={color} strokeOpacity="0.55" strokeDasharray="1.5 2.5" />
      <circle cx="18" cy="18" r="3" fill={color} />
    </svg>
  );
}
