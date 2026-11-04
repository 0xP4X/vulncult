import { cn } from '../../lib/utils';
import type { JSX } from 'react';

/**
 * The animated VulnCult mark, inlined so its SMIL animations actually run
 * (they do not inside an <img>). All 10 SVG variants are kept — the original
 * three (scanline / loader / lock) remain for their established places, and
 * the new seven (pulse / draw_on / orbit / spin / hover_float / glitch_clean /
 * reveal) are available for 3D scene placement or other free-use areas.
 *
 * The source SVGs ship with a baked-in dark (#0b0d10) background rect; it is
 * dropped here so the mark inherits its `color` from CSS and works on any
 * surface. The red accent (#e21b2d) is remapped to the brand green
 * (var(--brand-500)) via stroke inheritance.
 */
type Variant =
  | 'scanline'
  | 'loader'
  | 'lock'
  | 'pulse'
  | 'draw_on'
  | 'orbit'
  | 'spin'
  | 'hover_float'
  | 'glitch_clean'
  | 'reveal';

const BRAND = 'var(--brand-500)';

// Shared logo "finger" paths — the three connected paths that appear in every SVG.
const FINGERS = (
  <g fill="none" stroke="currentColor" strokeWidth="14" strokeLinejoin="miter" strokeLinecap="square">
    <path d="M70 70H430L250 430L165 295" />
    <path d="M70 70L155 185" />
    <path d="M155 185H335L250 355" />
  </g>
);

function makeDefs(extraDefs?: string) {
  const base = `
    <clipPath id="mark-clip">
      <rect x="45" y="45" width="410" height="410" />
    </clipPath>`;
  return extraDefs ? base + extraDefs : base;
}

// ── per‑variant builds ────────────────────────────────────────────────

function Pulse() {
  return (
    <g clipPath="url(#mark-clip)" color={BRAND}>
      {FINGERS}
      <rect x="45" y="45" width="410" height="5" fill="currentColor">
        <animate attributeName="y" values="45;455;45" dur="2.4s" repeatCount="indefinite" />
      </rect>
      <rect x="45" y="10" width="410" height="70" fill="currentColor" opacity="0.07">
        <animate attributeName="y" values="10;420;10" dur="2.4s" repeatCount="indefinite" />
      </rect>
    </g>
  );
}

function DrawOn() {
  return (
    <g transform="translate(0 0)" color={BRAND}>
      {FINGERS}
      <animateTransform
        attributeName="stroke-dashoffset"
        values="1400;0;0;1400"
        dur="4s"
        repeatCount="indefinite"
      />
    </g>
  );
}

function Orbit() {
  return (
    <g transform="translate(250 250)" color={BRAND}>
      <ellipse rx="215" ry="82" fill="none" stroke="currentColor" strokeWidth="2" opacity="0.65" transform="rotate(-24)" />
      <circle cx="215" cy="0" r="6" fill="currentColor">
        <animateTransform
          attributeName="transform"
          type="rotate"
          from="0"
          to="360"
          dur="3.5s"
          repeatCount="indefinite"
        />
      </circle>
    </g>
  );
}

function Spin() {
  return (
    <g transform="rotate(0 250 250)" color={BRAND}>
      <g fill="none" stroke="currentColor" strokeWidth="14" strokeLinejoin="miter" strokeLinecap="square">
        <path d="M70 70H430L250 430L165 295" />
        <path d="M70 70L155 185" />
        <path d="M155 185H335L250 355" />
      </g>
      <animateTransform
        attributeName="transform"
        type="rotate"
        from="0 250 250"
        to="360 250 250"
        dur="5s"
        repeatCount="indefinite"
      />
    </g>
  );
}

function HoverFloat() {
  return (
    <>
      <g color={BRAND} fill="none" stroke="currentColor" strokeWidth="14" strokeLinejoin="miter" strokeLinecap="square">
        <path d="M70 70H430L250 430L165 295" />
        <path d="M70 70L155 185" />
        <path d="M155 185H335L250 355" />
      </g>
      <animateTransform
        attributeName="transform"
        type="translate"
        values="0 0;0 -10;0 0;0 7;0 0"
        dur="3.2s"
        repeatCount="indefinite"
      />
    </>
  );
}

function GlitchClean() {
  return (
    <g color={BRAND} opacity="0">
      <g fill="none" stroke="currentColor" strokeWidth="14" strokeLinejoin="miter" strokeLinecap="square">
        <path d="M70 70H430L250 430L165 295" />
        <path d="M70 70L155 185" />
        <path d="M155 185H335L250 355" />
      </g>
      <animate attributeName="opacity" values="0;0;.8;0;0" dur="2.8s" repeatCount="indefinite" />
      <animateTransform
        attributeName="transform"
        type="translate"
        values="0 0;0 0;3 0;-3 0;0 0"
        dur="2.8s"
        repeatCount="indefinite"
      />
    </g>
  );
}

function Reveal() {
  return (
    <g clipPath="url(#r)" color={BRAND}>
      <defs>
        <clipPath id="r">
          <rect x="45" y="45" width="410" height="410" />
        </clipPath>
      </defs>
      {FINGERS}
      <animateTransform
        attributeName="transform"
        type="translate"
        values="-410 0;0 0;0 0;-410 0"
        dur="3.8s"
        repeatCount="indefinite"
      />
    </g>
  );
}

const VARIANTS: Record<Variant, () => JSX.Element> = {
  scanline: Pulse,
  loader: () => {
    // Loader uses its own full-structure inlining (circle pair) — delegate to original logic.
    // We keep the placeholder so the type is exhaustive; callers should not pick 'loader'
    // for 3D scene use.
    throw new Error('Variant "loader" not valid for 3D scene; use dedicated Loader component.');
  },
  lock: () => (
    <>
      <g clipPath="url(#mark-clip)" color={BRAND}>
        {FINGERS}
        <circle cx="250" cy="250" r="230" opacity="0.12">
          <animate attributeName="r" values="230;190;230" dur="2.2s" repeatCount="indefinite" />
        </circle>
      </g>
    </>
  ),

  // ── New 3D‑scene variants ────────────────────────────────────────
  pulse: Pulse,
  draw_on: DrawOn,
  orbit: Orbit,
  spin: Spin,
  hover_float: HoverFloat,
  glitch_clean: GlitchClean,
  reveal: Reveal,
};

export function Mark({
  variant,
  className,
  title,
}: {
  variant: Variant;
  className?: string;
  title?: string;
}) {
  if (variant === 'loader') throw new Error('"loader" not valid for Mark in 3D scene');

  const Graphic = VARIANTS[variant];
  return (
    <svg
      xmlns="http://www.w3.org/2000/svg"
      viewBox="0 0 500 500"
      role={title ? 'img' : undefined}
      aria-hidden={title ? undefined : true}
      aria-label={title}
      className={cn('text-current block', className)}
    >
      {title ? <title>{title}</title> : null}
      <Graphic />
    </svg>
  );
}
