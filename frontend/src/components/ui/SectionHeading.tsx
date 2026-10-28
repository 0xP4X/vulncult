import type { ReactNode } from 'react';
import { cn } from '../../lib/utils';

export function SectionHeading({
  eyebrow,
  title,
  description,
  align = 'left',
  action,
  className,
}: {
  eyebrow?: string;
  title: string;
  description?: string;
  align?: 'left' | 'center';
  action?: ReactNode;
  className?: string;
}) {
  return (
    <div
      className={cn(
        'mb-4 flex flex-col gap-2 sm:mb-6',
        align === 'center'
          ? 'mx-auto max-w-2xl text-center'
          : 'items-start justify-between lg:flex-row lg:items-end',
        className,
      )}
    >
      <div className={cn(align === 'center' ? 'mx-auto' : 'max-w-2xl')}>
        {eyebrow ? (
          <p className="text-[0.68rem] font-semibold text-muted">{eyebrow}</p>
        ) : null}
        <h2 className="mt-1 font-display text-[1.15rem] font-bold tracking-[-0.01em] text-ink sm:text-[1.3rem]">
          {title}
        </h2>
        {description ? (
          <p className="mt-1.5 text-[0.82rem] leading-6 text-muted">{description}</p>
        ) : null}
      </div>
      {action ? <div className="shrink-0">{action}</div> : null}
    </div>
  );
}
