import { useId } from 'react';
import { cn, postureLabel } from '../../lib/utils';

const tones = [
  { min: 80, from: '#059669', to: '#34d399' },
  { min: 60, from: '#d97706', to: '#fbbf24' },
  { min: 40, from: '#ea580c', to: '#f97316' },
  { min: 0, from: '#dc2626', to: '#ef4444' },
];

export function PostureScore({
  score,
  size = 74,
  className,
}: {
  score: number;
  size?: number;
  className?: string;
}) {
  const gradientId = `posture-${useId().replace(/[^a-zA-Z0-9_-]/g, '')}`;
  const tone = tones.find((candidate) => score >= candidate.min) ?? tones[tones.length - 1];

  return (
    <div
      className={cn('relative shrink-0', className)}
      style={{ height: size, width: size }}
      role="img"
      aria-label={`Security posture ${score} out of 100, ${postureLabel(score)}`}
      title={`Severity-weighted security posture: ${score}/100 (${postureLabel(score)})`}
    >
      <svg viewBox="0 0 100 100" className="h-full w-full -rotate-90">
        <defs>
          <linearGradient id={gradientId} x1="0" y1="0" x2="1" y2="1">
            <stop offset="0%" stopColor={tone.from} />
            <stop offset="100%" stopColor={tone.to} />
          </linearGradient>
        </defs>
        <circle
          cx="50"
          cy="50"
          r="42"
          pathLength="100"
          fill="none"
          stroke="currentColor"
          strokeWidth="9"
          className="text-line"
        />
        <circle
          cx="50"
          cy="50"
          r="42"
          pathLength="100"
          fill="none"
          stroke={`url(#${gradientId})`}
          strokeWidth="9"
          strokeLinecap="round"
          strokeDasharray={`${score} 100`}
        />
      </svg>
      <div className="absolute inset-0 flex items-center justify-center">
        <span className="font-display text-xl font-bold text-ink">{score}</span>
      </div>
    </div>
  );
}
