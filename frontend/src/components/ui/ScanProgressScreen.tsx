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

  if (!visible) return null;

  return createPortal(
    <div
      className="scan-progress-screen"
      role="status"
      aria-label={`Scan progress: ${progress}% complete`}
    >
      {/* Animated lock-on/targeting SVG */}
      <div className="w-full max-w-[280px] mx-auto mb-6">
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
          <g fill="none" stroke="currentColor" stroke-width="10" stroke-linejoin="miter" stroke-linecap="square" opacity="0.12">
            <path d="M70 70H430L250 430L165 295" />
            <path d="M70 70L155 185" />
            <path d="M155 185H335L250 355" />
          </g>

          {/* Main scanning animation - centered */}
          <g transform="translate(250 250)">
            {/* Outer targeting brackets - pulse with progress */}
            <g stroke-width="3" stroke-linecap="square">
              <g className="scan-progress-brackets-outer" style={{ opacity: 0.35 + progress * 0.0065 }}>
                <path d="M-200 -200 H-120 M-200 -200 V-120" />
                <path d="M120 -200 H200 M200 -200 V-120" />
                <path d="M-200 120 H-120 M-200 200 V120" />
                <path d="M120 120 H200 M200 200 V120" />
              </g>

              {/* Inner targeting brackets */}
              <g className="scan-progress-brackets-inner" style={{ opacity: 0.65 + progress * 0.0035, strokeWidth: 2 + progress * 0.02 }}>
                <path d="M-120 -120 H-60 M-120 -120 V-60" />
                <path d="M60 -120 H120 M120 -120 V-60" />
                <path d="M-120 60 H-60 M-120 120 V60" />
                <path d="M60 60 H120 M120 120 V60" />
              </g>

              {/* Center crosshair */}
              <g opacity={0.75} stroke-width="2">
                <line x1="-40" y1="0" x2="-20" y2="0" />
                <line x1="20" y1="0" x2="40" y2="0" />
                <line x1="0" y1="-40" x2="0" y2="-20" />
                <line x1="0" y1="20" x2="0" y2="40" />
              </g>
            </g>

            {/* Scanning sweep lines */}
            <g clip-path="url(#scan-target-clip)" stroke-width="2" stroke-linecap="round">
              <g>
                <animateTransform
                  attributeName="transform"
                  type="translate"
                  values="0 -220; 0 220; 0 -220"
                  dur="3s"
                  repeatCount="indefinite"
                />
                <line className="scan-progress-sweep-primary" x1="-220" y1="0" x2="220" y2="0" opacity="0.85" />
                <line className="scan-progress-sweep-glow" x1="-220" y1="0" x2="220" y2="0" opacity="0.25" stroke-width="8" />
              </g>

              <g opacity="0.45">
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

              {[0, 1, 2].map((i) => (
                <g key={i} opacity="0.25" stroke-width="1">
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
                    values="0.5; 0"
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
              opacity={0.85}
            />
            <circle
              className="scan-progress-center-glow"
              cx="0"
              cy="0"
              r={12 + progress * 0.1}
              fill="currentColor"
              opacity={0.12 + progress * 0.002}
            />
          </g>
        </svg>
      </div>

      {/* Progress content - minimal */}
      <div className="w-full max-w-sm px-6 text-center">
        {/* Progress percentage */}
        <div className="flex items-baseline justify-center gap-2 mb-3">
          <span
            className="font-display text-4xl font-bold tabular-nums text-ink scan-progress-percentage"
          >
            {Math.min(Math.round(progress), 100)}%
          </span>
        </div>

        {/* Progress bar */}
        <div className="h-2.5 overflow-hidden rounded-full bg-brand-100 dark:bg-brand-500/15 mb-4">
          <div
            className="scan-progress-bar"
            style={{
              width: `${Math.max(3, Math.min(progress, 100))}%`,
            }}
          />
        </div>

        {/* Current stage - single line */}
        <p className="text-sm font-medium text-ink mb-4">{stage}</p>

        {/* Cancel button */}
        {onCancel && progress < 100 && (
          <button
            type="button"
            onClick={onCancel}
            className="scan-progress-cancel-btn"
            aria-label="Cancel assessment"
          >
            <X className="h-4 w-4" />
            Cancel assessment
          </button>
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
            <span className="font-medium">Complete. Redirecting…</span>
          </div>
        )}
      </div>
    </div>,
    document.body,
  );
}