import type { ButtonHTMLAttributes, ComponentPropsWithoutRef } from 'react';
import { Link } from 'react-router-dom';
import { cn } from '../../lib/utils';

type ButtonVariant = 'primary' | 'secondary' | 'ghost' | 'dark' | 'light' | 'destructive';
type ButtonSize = 'sm' | 'md' | 'lg';

/* VirusTotal's button language: flat, squared, single accent fill.
   Radius is 2px on all controls — Google Material's compact density. */
const variants: Record<ButtonVariant, string> = {
  primary: 'bg-brand-fill text-white hover:bg-brand-fill-hover active:bg-brand-fill-hover',
  secondary:
    'border border-line bg-surface text-ink hover:border-line-strong hover:bg-surface-soft active:bg-surface-soft',
  ghost: 'text-muted-strong hover:bg-surface-soft hover:text-ink',
  dark: 'bg-navy-900 text-white hover:bg-brand-fill-hover',
  light: 'bg-white text-[#16202c] hover:bg-white/85',
  destructive: 'bg-red-600 text-white hover:bg-red-700 active:bg-red-800',
};

const sizes: Record<ButtonSize, string> = {
  sm: 'h-8 px-3 text-[0.78rem] rounded-sm',
  md: 'h-9 px-4 text-[0.82rem] rounded-sm',
  lg: 'h-10 px-5 text-[0.85rem] rounded-sm',
};

export function buttonClass(
  variant: ButtonVariant = 'primary',
  size: ButtonSize = 'md',
  className?: string,
) {
  return cn(
    'inline-flex items-center justify-center gap-2 whitespace-nowrap font-semibold transition-colors duration-200',
    'disabled:pointer-events-none disabled:opacity-55',
    'focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand-400 focus-visible:ring-offset-2 focus-visible:ring-offset-canvas',
    variants[variant],
    sizes[size],
    className,
  );
}

type ButtonProps = ButtonHTMLAttributes<HTMLButtonElement> & {
  variant?: ButtonVariant;
  size?: ButtonSize;
};

export function Button({ variant = 'primary', size = 'md', className, ...props }: ButtonProps) {
  return <button className={buttonClass(variant, size, className)} {...props} />;
}

type ButtonLinkProps = ComponentPropsWithoutRef<typeof Link> & {
  variant?: ButtonVariant;
  size?: ButtonSize;
};

export function ButtonLink({
  variant = 'primary',
  size = 'md',
  className,
  ...props
}: ButtonLinkProps) {
  return <Link className={buttonClass(variant, size, className)} {...props} />;
}

type ButtonAnchorProps = ComponentPropsWithoutRef<'a'> & {
  variant?: ButtonVariant;
  size?: ButtonSize;
};

export function ButtonAnchor({
  variant = 'primary',
  size = 'md',
  className,
  ...props
}: ButtonAnchorProps) {
  return <a className={buttonClass(variant, size, className)} {...props} />;
}
