import { Link } from 'react-router-dom';
import { cn } from '../../lib/utils';

export function Mark({ className }: { className?: string }) {
  return (
    <svg
      className={cn('h-9 w-auto', className)}
      viewBox="0 0 34 38"
      fill="none"
      aria-hidden="true"
    >
      <path
        d="M17 1.5 32 7v12.6C32 29.2 25.8 35 17 37 8.2 35 2 29.2 2 19.6V7Z"
        fill="var(--brand-500, #e8512e)"
      />
      <path
        d="m10.5 19.2 4.4 4.4 8.6-9.4"
        stroke="currentColor"
        strokeWidth="3"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}

export const BrandMark = Mark;

type LogoProps = {
  tone?: 'auto' | 'light' | 'dark';
  className?: string;
};

export function Logo({ tone = 'auto', className }: LogoProps) {
  const textColor =
    tone === 'dark' ? 'text-navy-900' : tone === 'light' ? 'text-white' : 'text-ink';

  return (
    <Link
      to="/"
      className={cn('flex items-center gap-2', textColor, className)}
    >
      <Mark />
      <span className="font-display font-bold text-lg tracking-tight">
        VulnCult
      </span>
    </Link>
  );
}

export default Logo;
