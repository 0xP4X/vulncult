import { useEffect, useState } from 'react';
import { createPortal } from 'react-dom';
import './ScanProgressScreen.css';

interface ScanProgressScreenProps {
  progress: number;
  stage: string;
  currentModule?: string;
  totalModules?: number;
  estimatedTimeRemaining?: number;
  modulesCompleted?: number;
  onCancel?: () => void;
}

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
      <div className="w-full max-w-sm px-6 text-center">
        <div className="flex items-baseline justify-center gap-2 mb-3">
          <span className="font-display text-4xl font-bold tabular-nums text-ink">
            {Math.min(Math.round(progress), 100)}%
          </span>
        </div>

        <div className="h-2.5 overflow-hidden rounded-full bg-brand-100 dark:bg-brand-500/15 mb-4">
          <div
            className="scan-progress-bar"
            style={{
              width: `${Math.max(3, Math.min(progress, 100))}%`,
            }}
          />
        </div>

        <p className="text-sm font-medium text-ink mb-4">{stage}</p>

        {onCancel && progress < 100 && (
          <button
            type="button"
            onClick={onCancel}
            className="scan-progress-cancel-btn"
            aria-label="Cancel assessment"
          >
            Cancel assessment
          </button>
        )}

        {progress >= 100 && (
          <div className="mt-4 flex items-center justify-center gap-2 text-emerald-600">
            <span className="font-medium">Complete. Redirecting…</span>
          </div>
        )}
      </div>
    </div>,
    document.body,
  );
}