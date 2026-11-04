import { cn } from '../../lib/utils';

/**
 * The animated VulnCult mark, inlined so its SMIL animations actually run
 * (they do not inside an <img>). Only the three variants that earn a place
 * are kept: the scan line for the hero, the loader for page transitions, and
 * the lock-on for the footer. The red from the source artwork is remapped to
 * the brand green so the marks sit inside the corporate palette.
 *
 * The source SVGs ship with a baked-in dark background; it is dropped here so
 * the mark inherits its color from CSS and works on any surface.
 */
type Variant = 'scanline' | 'loader' | 'lock';

// The source artwork accents this in red; the marks remap it to the brand green.
const BRAND = 'var(--brand-500)';

const PATHS = (
  <g fill="none" stroke="currentColor" strokeWidth="14" strokeLinejoin="miter" strokeLinecap="square">
    <path d="M70 70H430L250 430L165 295" />
    <path d="M70 70L155 185" />
    <path d="M155 185H335L250 355" />
  </g>
);

function Scanline() {
  return (
    <>
      <defs>
        <clipPath id="mark-scan-clip">
          <rect x="45" y="45" width="410" height="410" />
        </clipPath>
      </defs>
      {PATHS}
      <g clipPath="url(#mark-scan-clip)" color={BRAND}>
        <rect x="45" y="45" width="410" height="5" fill="currentColor">
          <animate attributeName="y" values="45;455;45" dur="2.8s" repeatCount="indefinite" />
        </rect>
        <rect x="45" y="10" width="410" height="70" fill="currentColor" opacity="0.07">
          <animate attributeName="y" values="10;420;10" dur="2.8s" repeatCount="indefinite" />
        </rect>
      </g>
    </>
  );
}

function Loader() {
  return (
    <>
      {PATHS}
      <g transform="translate(250 250)" fill="none">
        <circle r="218" stroke="currentColor" strokeOpacity="0.15" strokeWidth="6" />
        <circle r="218" stroke={BRAND} strokeWidth="6" strokeLinecap="round" strokeDasharray="170 1200">
          <animateTransform
            attributeName="transform"
            type="rotate"
            from="0"
            to="360"
            dur="1.8s"
            repeatCount="indefinite"
          />
        </circle>
      </g>
    </>
  );
}

function Lock() {
  return (
    <>
      {PATHS}
      <g color={BRAND} fill="none" stroke="currentColor" strokeWidth="3">
        <path d="M105 155V105H155M345 105H395V155M105 345V395H155M345 395H395V345" />
        <circle cx="250" cy="250" r="230" opacity="0.12">
          <animate attributeName="r" values="230;190;230" dur="2.2s" repeatCount="indefinite" />
        </circle>
      </g>
    </>
  );
}

const VARIANTS = { scanline: Scanline, loader: Loader, lock: Lock };

export function Mark({
  variant,
  className,
  title,
}: {
  variant: Variant;
  className?: string;
  title?: string;
}) {
  const Graphic = VARIANTS[variant];
  return (
    <svg
      xmlns="http://www.w3.org/2000/svg"
      viewBox="0 0 500 500"
      role={title ? 'img' : undefined}
      aria-hidden={title ? undefined : true}
      aria-label={title}
      className={cn('text-current', className)}
    >
      {title ? <title>{title}</title> : null}
      <Graphic />
    </svg>
  );
}
