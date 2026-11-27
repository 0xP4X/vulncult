import { useId } from 'react';
import { cn } from '../../lib/utils';

export function SecurityRadar({
  className,
  label = 'Live external attack surface radar',
}: {
  className?: string;
  label?: string;
}) {
  const uid = useId().replace(/:/g, '');
  const sweepId = `${uid}-sweep`;
  const coreId = `${uid}-core`;

  return (
    <div className={cn('relative aspect-square', className)} role="img" aria-label={label}>
      <svg viewBox="0 0 320 320" className="h-full w-full">
        <defs>
          <radialGradient id={coreId} cx="50%" cy="50%" r="50%">
            <stop offset="0%" stopColor="#67e8f9" stopOpacity="0.22" />
            <stop offset="55%" stopColor="#0891b2" stopOpacity="0.08" />
            <stop offset="100%" stopColor="#071019" stopOpacity="0" />
          </radialGradient>
          <linearGradient id={sweepId} x1="0" y1="0" x2="1" y2="0">
            <stop offset="0%" stopColor="#22d3ee" stopOpacity="0" />
            <stop offset="70%" stopColor="#22d3ee" stopOpacity="0.18" />
            <stop offset="100%" stopColor="#a5f3fc" stopOpacity="0.55" />
          </linearGradient>
        </defs>

        <circle cx="160" cy="160" r="150" fill={`url(#${coreId})`} />
        {[42, 78, 114, 148].map((radius, index) => (
          <circle
            key={radius}
            cx="160"
            cy="160"
            r={radius}
            fill="none"
            stroke="currentColor"
            strokeOpacity={index === 3 ? 0.28 : 0.16}
            strokeWidth="1"
          />
        ))}
        {[0, 45, 90, 135].map((angle) => {
          const radians = (angle * Math.PI) / 180;
          const x = Math.cos(radians) * 148;
          const y = Math.sin(radians) * 148;
          return (
            <g key={angle}>
              <line
                x1={160 - x}
                y1={160 - y}
                x2={160 + x}
                y2={160 + y}
                stroke="currentColor"
                strokeOpacity="0.1"
                strokeWidth="1"
              />
            </g>
          );
        })}

        <g className="radar-sweep" style={{ transformOrigin: '160px 160px' }}>
          <path d="M160 160 L160 18 A142 142 0 0 1 260 60 Z" fill={`url(#${sweepId})`} />
          <line x1="160" y1="160" x2="160" y2="18" stroke="#67e8f9" strokeOpacity="0.65" strokeWidth="1.5" />
        </g>

        <g className="radar-orbit" style={{ transformOrigin: '160px 160px' }}>
          <circle cx="232" cy="116" r="3" fill="#6ee7b7" />
          <circle cx="232" cy="116" r="8" fill="none" stroke="#6ee7b7" strokeOpacity="0.35" />
        </g>
        <circle cx="108" cy="214" r="3.5" fill="#67e8f9" className="animate-pulse-soft" />
        <circle cx="205" cy="224" r="2.5" fill="#fbbf24" className="animate-pulse-soft" style={{ animationDelay: '1.1s' }} />
        <circle cx="102" cy="104" r="2" fill="#f87171" className="animate-pulse-soft" style={{ animationDelay: '0.5s' }} />
        <circle cx="160" cy="160" r="4" fill="#e8f2fa" />
        <circle cx="160" cy="160" r="12" fill="none" stroke="#e8f2fa" strokeOpacity="0.18" />
      </svg>
    </div>
  );
}
