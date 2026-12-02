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
