import { cn } from '../../lib/utils';

/**
 * Brand loader: the VulnCult mark. Spins via CSS so it respects
 * `prefers-reduced-motion` (motion-reduce) and sizing via className.
 */
export function Spinner({ className }: { className?: string }) {
  return (
    <svg
      viewBox="0 0 256 256"
      aria-hidden="true"
      className={cn(
        'h-6 w-6 animate-spin [animation-duration:1.4s] motion-reduce:animate-none',
        className,
      )}
    >
      <g transform="translate(128 128)">
        <path
          d="M-92-70 H82 L22 42 L-2 82 L-36 18"
          fill="none"
          stroke="currentColor"
          strokeWidth="24"
          strokeLinecap="square"
          strokeLinejoin="miter"
        />
      </g>
    </svg>
  );
}
