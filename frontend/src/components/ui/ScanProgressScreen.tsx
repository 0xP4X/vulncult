import { useEffect, useState } from 'react';
import { createPortal } from 'react-dom';
import { X } from '@phosphor-icons/react';
import './ScanProgressScreen.css';

interface ScanProgressScreenProps {
  /** Current progress percentage (0-100) */
  progress: number;
  /** Current stage name */
  stage: string;
  /** Optional: current module being scanned */
  currentModule?: string;
  /** Optional: total modules to scan */
  totalModules?: number;
  /** Optional: estimated time remaining in seconds */
  estimatedTimeRemaining?: number;
  /** Optional: modules completed count */
  modulesCompleted?: number;
  /** Optional: callback when user cancels the scan */
  onCancel?: () => void;
}

/**
 * Full-screen scan progress screen with intuitive animated SVG and progress bar.
 * Used during assessment runs to show real-time scanning progress.
 * Animation: Converging scan lines with center target - evokes "locking on" to target.
 */
export function ScanProgressScreen({
  progress,
  stage,
  currentModule,
  totalModules,
  estimatedTimeRemaining,
  modulesCompleted,
  onCancel,
}: ScanProgressScreenProps) {
  const [visible, setVisible] = useState(true);

  useEffect(() => {
    if (progress >= 100) {
      const timer = setTimeout(() => setVisible(false), 1500);
      return () => clearTimeout(timer);
    }
  }, [progress]);

  // Format time remaining
  const formatTime = (seconds: number) => {
    if (seconds < 60) return `${Math.ceil(seconds)}s`;
    const mins = Math.floor(seconds / 60);
    const secs = seconds % 60;
    return secs > 0 ? `${mins}m ${secs}s` : `${mins}m`;
  };

  if (!visible) return null;

  return createPortal(
    <div
      className="scan-progress-screen"
      role="status"
      aria-label={`Scan progress: ${progress}% complete`}
    >
      {/* Animated lock-on/targeting SVG */}
      <div className="w-full max-w-[320px] mx-auto mb-8">
        <svg
          viewBox="0 0 500 500"
          className="scan-progress-svg"
          aria-hidden="true"
          role="img"
        >
          <defs>
            <clipPath id="scan-target-clip">
              <rect x="0" y="0" width="500" height="500" />
            </clipPath>
          </defs>
          <rect width="500" height="500" fill="transparent" />

          {/* Static VulnCult mark - subtle background */}
          <g fill="none" stroke="currentColor" stroke-width="10" stroke-linejoin="miter" stroke-linecap="square" opacity="0.15">
            <path d="M70 70H430L250 430L165 295" />
            <path d="M70 70L155 185" />
            <path d="M155 185H335L250 355" />
          </g>

          {/* Main scanning animation - centered */}
          <g transform="translate(250 250)">
            {/* Outer targeting brackets - pulse with progress */}
            <g stroke-width="3" stroke-linecap="square">
              <g className="scan-progress-brackets-outer" style={{ opacity: 0.4 + progress * 0.006 }}>
                {/* Top-left bracket */}
                <path d="M-200 -200 H-120 M-200 -200 V-120" />
                {/* Top-right bracket */}
                <path d="M120 -200 H200 M200 -200 V-120" />
                {/* Bottom-left bracket */}
                <path d="M-200 120 H-120 M-200 200 V120" />
                {/* Bottom-right bracket */}
                <path d="M120 120 H200 M200 200 V120" />
              </g>

              {/* Inner targeting brackets - tighter, brighter */}
              <g className="scan-progress-brackets-inner" style={{ opacity: 0.7 + progress * 0.003, strokeWidth: 2 + progress * 0.02 }}>
                <path d="M-120 -120 H-60 M-120 -120 V-60" />
                <path d="M60 -120 H120 M120 -120 V-60" />
                <path d="M-120 60 H-60 M-120 120 V60" />
                <path d="M60 60 H120 M120 120 V60" />
              </g>

              {/* Center crosshair - the "target" */}
              <g opacity={0.8} stroke-width="2">
                <line x1="-40" y1="0" x2="-20" y2="0" />
                <line x1="20" y1="0" x2="40" y2="0" />
                <line x1="0" y1="-40" x2="0" y2="-20" />
                <line x1="0" y1="20" x2="0" y2="40" />
              </g>
            </g>

            {/* Scanning sweep lines - horizontal lines that move */}
            <g clip-path="url(#scan-target-clip)" stroke-width="2" stroke-linecap="round">
              {/* Primary sweep line - moves top to bottom */}
              <g>
                <animateTransform
                  attributeName="transform"
                  type="translate"
                  values="0 -220; 0 220; 0 -220"
                  dur="3s"
                  repeatCount="indefinite"
                />
                <line className="scan-progress-sweep-primary" x1="-220" y1="0" x2="220" y2="0" opacity="0.9" />
                {/* Glow trail */}
                <line className="scan-progress-sweep-glow" x1="-220" y1="0" x2="220" y2="0" opacity="0.3" stroke-width="8" />
              </g>

              {/* Secondary sweep line - offset */}
              <g opacity="0.5">
                <animateTransform
                  attributeName="transform"
                  type="translate"
                  values="0 -220; 0 220; 0 -220"
                  dur="3s"
                  repeatCount="indefinite"
                  begin="1.5s"
                />
                <line className="scan-progress-sweep-secondary" x1="-180" y1="0" x2="180" y2="0" />
              </g>

              {/* Fast scanning lines - multiple quick passes */}
              {[0, 1, 2].map((i) => (
                <g key={i} opacity="0.3" stroke-width="1">
                  <animateTransform
                    attributeName="transform"
                    type="translate"
                    values="0 -220; 0 220; 0 -220"
                    dur="1.5s"
                    repeatCount="indefinite"
                    begin={`${i * 0.5}s`}
                  />
                  <line x1="-150" y1="0" x2="150" y2="0" />
                </g>
              ))}
            </g>

            {/* Concentric circles - radar/ping effect */}
            <g fill="none" stroke-width="2" stroke-linecap="round">
              {[0, 1, 2].map((i) => (
                <circle key={i} cx="0" cy="0" r="0" opacity="0" stroke="currentColor">
                  <animate
                    attributeName="r"
                    values="0; 240"
                    dur="2.5s"
                    begin={`${i * 0.8}s`}
                    repeatCount="indefinite"
                  />
                  <animate
                    attributeName="opacity"
                    values="0.6; 0"
                    dur="2.5s"
                    begin={`${i * 0.8}s`}
                    repeatCount="indefinite"
                  />
                </circle>
              ))}
            </g>

            {/* Center dot - pulses with activity */}
            <circle
              className="scan-progress-center-dot"
              cx="0"
              cy="0"
              r={6 + progress * 0.08}
              fill="currentColor"
              opacity={0.9}
            />
            <circle
              className="scan-progress-center-glow"
              cx="0"
              cy="0"
              r={12 + progress * 0.1}
              fill="currentColor"
              opacity={0.15 + progress * 0.002}
            />
          </g>
        </svg>
      </div>

      {/* Progress content */}
      <div className="w-full max-w-md px-6 text-center">
        {/* Progress percentage */}
        <div className="flex items-baseline justify-center gap-2 mb-4">
          <span
            className="font-display text-5xl font-bold tabular-nums text-ink scan-progress-percentage"
          >
            {Math.min(Math.round(progress), 100)}%
          </span>
          {progress >= 100 && (
            <span className="text-lg font-semibold text-emerald-600 animate-pulse">
              Complete
            </span>
          )}
        </div>

        {/* Progress bar */}
        <div className="h-3 overflow-hidden rounded-full bg-brand-100 dark:bg-brand-500/15 mb-6">
          <div
            className="scan-progress-bar"
            style={{
              width: `${Math.max(3, Math.min(progress, 100))}%`,
            }}
          />
        </div>

        {/* Current stage */}
        <div className="mb-2">
          <p className="text-[0.875rem] font-medium text-ink">{stage}</p>
          {currentModule && (
            <p className="mt-1 text-[0.8125rem] font-mono text-brand-600 dark:text-brand-400">
              Scanning: {currentModule}
            </p>
          )}
        </div>

        {/* Modules progress */}
        {totalModules && modulesCompleted !== undefined && (
          <div className="mb-4 flex items-center justify-center gap-2 text-[0.75rem] text-muted">
            <span className="font-mono tabular-nums text-ink">
              {modulesCompleted} / {totalModules} modules
            </span>
            <span className="text-muted/50">•</span>
            <span>
              {progress < 100 ? 'scanning' : 'completed'}
            </span>
          </div>
        )}

        {/* Estimated time remaining */}
        {estimatedTimeRemaining && estimatedTimeRemaining > 0 && progress < 100 && (
          <div className="flex items-center justify-center gap-1.5 text-[0.75rem] text-muted">
            <svg
              className="h-4 w-4"
              fill="none"
              stroke="currentColor"
              viewBox="0 0 24 24"
              aria-hidden="true"
            >
              <path
                strokeLinecap="round"
                strokeLinejoin="round"
                strokeWidth={2}
                d="M12 8v4l3 3m6-3a9 9 0 11-18 0 9 9 0 0118 0z"
              />
            </svg>
            <span>Estimated time remaining: <span className="font-mono tabular-nums text-ink">{formatTime(estimatedTimeRemaining)}</span></span>
          </div>
        )}

        {/* Cancel button */}
        {onCancel && progress < 100 && (
          <div className="mt-6">
            <button
              type="button"
              onClick={onCancel}
              className="scan-progress-cancel-btn"
              aria-label="Cancel assessment"
            >
              <X className="h-4 w-4" />
              Cancel assessment
            </button>
          </div>
        )}

        {/* Completion message */}
        {progress >= 100 && (
          <div className="mt-4 flex items-center justify-center gap-2 text-emerald-600">
            <svg
              className="h-5 w-5"
              fill="currentColor"
              viewBox="0 0 20 20"
              aria-hidden="true"
            >
              <path
                fillRule="evenodd"
                d="M10 18a8 8 0 100-16 8 8 0 000 16zm3.707-9.293a1 1 0 00-1.414-1.414L9 10.586 7.707 9.293a1 1 0 00-1.414 1.414l2 2a1 1 0 001.414 0l4-4z"
                clipRule="evenodd"
              />
            </svg>
            <span className="font-medium">Assessment complete. Redirecting…</span>
          </div>
        )}
      </div>
    </div>,
    document.body,
  );
}