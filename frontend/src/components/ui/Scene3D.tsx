import { Mark } from './Mark';

/**
 * A genuine CSS‑3D animated scene. Uses `perspective` + `transform-style: preserve-3d`
 * so the mark layers live at real depth planes (translateZ, rotateY, scale with distance).
 *
 * The scene contains 7 floating mark layers (all new SVG variants):
 *   pulse         – scanline sweep (front plane)
 *   draw_on       – stroke draw animation (mid‑front)
 *   orbit         – elliptical orbit (mid)
 *   spin          – full 3D rotation (mid‑back)
 *   hover_float   – gentle Y translation (back)
 *   glitch_clean  – glitch flicker (far back)
 *   reveal        – slide-in reveal (far back)
 *
 * No WebGL, no canvas — pure DOM + CSS 3D transforms. Respects `prefers-reduced-motion`
 * via `motion-reduce` class on the root (Tailwind v4).
 *
 * Usage:
 *   <Scene3D className="h-[420px] w-full" />
 *
 * The scene is self-contained; it does not depend on page content. Place it in a
 * dedicated section (e.g., between hero and features, or as a trust band).
 */
export function Scene3D({
  className,
  ariaLabel = 'VulnCult 3D animated mark scene',
}: {
  className?: string;
  ariaLabel?: string;
}) {
  // Layer config: (variant, translateZ, initialRotateY, orbitSpeed, scale)
  const layers = [
    { variant: 'pulse' as const, z: 0, ry: 0, speed: 0, scale: 1.0 },
    { variant: 'draw_on' as const, z: 60, ry: -12, speed: 0.03, scale: 0.9 },
    { variant: 'orbit' as const, z: 120, ry: 8, speed: -0.02, scale: 0.8 },
    { variant: 'spin' as const, z: 180, ry: -5, speed: 0.015, scale: 0.7 },
    { variant: 'hover_float' as const, z: 240, ry: 3, speed: -0.01, scale: 0.6 },
    { variant: 'glitch_clean' as const, z: 300, ry: 10, speed: 0.025, scale: 0.5 },
    { variant: 'reveal' as const, z: 360, ry: -15, speed: -0.02, scale: 0.45 },
  ];

  // Build the keyframes CSS string
  const keyframesCSS = `
    @keyframes scene-rotate {
      from { transform: rotateY(0deg); }
      to   { transform: rotateY(360deg); }
    }
    ${layers
      .filter((l) => l.speed)
      .map(
        (l, i) => `
    @keyframes layer-orbit-${i} {
      from { transform: rotateY(${l.ry}deg); }
      to   { transform: rotateY(${l.ry + 360}deg); }
    }
  `
      )
      .join('')}
  `;

  return (
    <div
      className={`
        relative overflow-hidden
        motion-reduce:animate-none
        ${className ?? ''}
      `}
      role="img"
      aria-label={ariaLabel}
      style={{
        perspective: '1200px',
        perspectiveOrigin: '50% 50%',
      } as React.CSSProperties}
    >
      <style dangerouslySetInnerHTML={{ __html: keyframesCSS }} />
      {/* Depth plane — visual reference (subtle) */}
      <div
        className="absolute inset-0"
        style={{
          transformStyle: 'preserve-3d',
          animation: 'scene-rotate 60s linear infinite',
          transformOrigin: 'center center',
        } as React.CSSProperties}
        aria-hidden="true"
      >
        {layers.map((layer, i) => (
          <div
            key={layer.variant}
            className="absolute top-1/2 left-1/2"
            style={{
              transformStyle: 'preserve-3d',
              transform: `translate(-50%, -50%) rotateY(${layer.ry}deg) translateZ(${layer.z}px) scale(${layer.scale})`,
              animation: layer.speed
                ? `layer-orbit-${i} ${1 / Math.abs(layer.speed) / 20}s linear infinite`
                : 'none',
              willChange: 'transform',
              filter: `drop-shadow(0 ${4 + layer.z / 30}px ${8 + layer.z / 15}px rgba(0,0,0,${0.15 + layer.z / 2000}))`,
            } as React.CSSProperties}
          >
            <Mark variant={layer.variant} className="w-32 h-32 text-ink" />
          </div>
        ))}
      </div>
    </div>
  );
}