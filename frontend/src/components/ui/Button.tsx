import type { ButtonHTMLAttributes, ComponentPropsWithoutRef } from 'react';
import { Link } from 'react-router-dom';
import { cn } from '../../lib/utils';

type ButtonVariant = 'primary' | 'secondary' | 'ghost' | 'dark' | 'light';
type ButtonSize = 'sm' | 'md' | 'lg';

const variants: Record<ButtonVariant, string> = {
  primary:
    'bg-brand-500 text-white shadow-soft hover:bg-brand-600 active:bg-brand-700',
  secondary:
    'border border-line bg-surface text-ink hover:border-brand-200 hover:bg-brand-50 active:bg-brand-100',
  ghost: 'text-muted-strong hover:bg-black/5 hover:text-ink dark:hover:bg-white/5',
  dark: 'bg-navy-900 text-white hover:bg-navy-800 active:bg-navy-700',
  light: 'bg-white text-navy-900 shadow-soft hover:bg-brand-50 active:bg-brand-100',
};

const sizes: Record<ButtonSize, string> = {
  sm: 'h-9 rounded px-3.5 text-[0.8rem]',
  md: 'h-11 rounded px-5 text-sm',
  lg: 'h-12 rounded px-6 text-[0.95rem]',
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
