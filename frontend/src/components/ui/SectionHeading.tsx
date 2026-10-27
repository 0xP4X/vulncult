import type { ReactNode } from 'react';
import { cn } from '../../lib/utils';

export function SectionHeading({
  eyebrow,
  title,
  description,
  align = 'center',
  action,
  className,
}: {
  eyebrow: string;
  title: string;
  description?: string;
  align?: 'left' | 'center';
  action?: ReactNode;
  className?: string;
}) {
  return (
    <div
      className={cn(
        'mb-8 flex flex-col gap-6 sm:mb-10',
        align === 'center'
          ? 'mx-auto max-w-2xl text-center'
          : 'items-start justify-between lg:flex-row lg:items-end',
        className,
      )}
    >
      <div className={cn(align === 'center' ? 'mx-auto' : 'max-w-2xl')}>
        <span className="text-[0.7rem] font-semibold tracking-[0.1em] text-brand-600 dark:text-brand-400">
          {eyebrow}
        </span>
        <h2 className="mt-3 font-display text-[1.85rem] font-bold tracking-[-0.03em] text-ink sm:text-[2.1rem] lg:text-[2.3rem] lg:leading-[1.12]">
          {title}
        </h2>
        {description ? (
          <p className="mt-3.5 text-[0.93rem] leading-7 text-muted">{description}</p>
        ) : null}
      </div>
      {action ? <div className="shrink-0">{action}</div> : null}
    </div>
  );
}
