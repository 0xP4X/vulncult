import { useEffect, useState } from 'react';
import { createPortal } from 'react-dom';

/**
 * Full-screen splash loader using the VulnCult scanline animation.
 * Shows for a minimum duration to avoid flashing.
 */
function PageLoaderInner() {
  return createPortal(
    <div
      className="fixed inset-0 z-[100] flex items-center justify-center bg-canvas"
      role="status"
      aria-label="Loading page"
    >
      <svg
        viewBox="0 0 500 500"
        className="w-full max-w-[160px] mx-auto"
        aria-hidden="true"
        role="img"
        style={{ color: 'var(--brand-500)' }}
      >
        <defs>
          <clipPath id="page-loader-scanline-clip">
            <rect x="45" y="45" width="410" height="410" />
          </clipPath>
        </defs>
        <rect width="500" height="500" fill="transparent" />
        <g fill="none" stroke="currentColor" stroke-width="14" stroke-dasharray="1400" stroke-dashoffset="1400" stroke-linejoin="miter" stroke-linecap="square">
          <path d="M70 70H430L250 430L165 295" />
          <path d="M70 70L155 185" />
          <path d="M155 185H335L250 355" />
          <animate attributeName="stroke-dashoffset" values="1400;0;0;1400" dur="4s" repeatCount="indefinite" />
        </g>
        <g clip-path="url(#page-loader-scanline-clip)">
          <rect x="45" y="45" width="410" height="5" fill="currentColor">
            <animate attributeName="y" values="45;455;45" dur="2.8s" repeatCount="indefinite" />
          </rect>
          <rect x="45" y="10" width="410" height="70" fill="currentColor" opacity="0.07">
            <animate attributeName="y" values="10;420;10" dur="2.8s" repeatCount="indefinite" />
          </rect>
        </g>
      </svg>
    </div>,
    document.body,
  );
}

/**
 * Wrapper component that ensures a minimum loading display time.
 * Usage: <WithMinLoading minMs={800}><YourComponent /></WithMinLoading>
 */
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
    // Content is ready (mounted)
    setContentReady(true);
  }, []);

  // Show fallback until BOTH conditions are met: min time elapsed AND content ready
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

/**
 * PageLoader - exports the inner loader for backward compatibility
 * and the wrapper for proper Suspense integration.
 */
export function PageLoader() {
  return <PageLoaderInner />;
}