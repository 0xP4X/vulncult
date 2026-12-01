import { useEffect, useState } from 'react';
import './PageLoader.css';

/**
 * Route-level loading indicator. Renders nothing for the first 150ms so fast
 * navigations never flash a loader, then shows a thin scan line under the
 * header while the page chunk loads. The page area keeps its height so the
 * footer does not jump.
 */
export function RouteProgress({ label = 'Loading page' }: { label?: string }) {
  const [visible, setVisible] = useState(false);

  useEffect(() => {
    const timer = window.setTimeout(() => setVisible(true), 150);
    return () => window.clearTimeout(timer);
  }, []);

  return (
    <div className="min-h-[60vh]" role="status" aria-live="polite" aria-busy="true">
      {visible ? (
        <>
          <div className="route-progress" aria-hidden="true">
            <span className="route-progress-bar" />
          </div>
          <span className="sr-only">{label}</span>
        </>
      ) : null}
    </div>
  );
}
