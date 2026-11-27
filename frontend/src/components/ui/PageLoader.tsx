import { useEffect, useState } from 'react';
import { createPortal } from 'react-dom';
import './PageLoader.css';

function PageLoaderInner() {
  return createPortal(
    <div className="page-loader" role="status" aria-label="Loading page">
      <div className="breathing-dots" aria-hidden="true">
        <span className="dot" />
        <span className="dot" />
        <span className="dot" />
        <span className="dot" />
      </div>
    </div>,
    document.body,
  );
}

export function WithMinLoading({
  children,
  minMs = 800,
  fallback = <PageLoaderInner />,
}: {
  children: React.ReactNode;
  minMs?: number;
  fallback?: React.ReactNode;
}) {
  const [showFallback, setShowFallback] = useState(true);
  const [minTimeElapsed, setMinTimeElapsed] = useState(false);
  const [contentReady, setContentReady] = useState(false);

  useEffect(() => {
    const timer = setTimeout(() => setMinTimeElapsed(true), minMs);
    return () => clearTimeout(timer);
  }, [minMs]);

  useEffect(() => {
    setContentReady(true);
  }, []);

  useEffect(() => {
    if (minTimeElapsed && contentReady) {
      setShowFallback(false);
    }
  }, [minTimeElapsed, contentReady]);

  if (showFallback) {
    return <>{fallback}</>;
  }

  return <>{children}</>;
}

export function PageLoader() {
  return <PageLoaderInner />;
}