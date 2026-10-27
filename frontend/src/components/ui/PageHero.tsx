import type { ReactNode } from 'react';
import { Container } from './Container';

export function PageHero({
  eyebrow,
  title,
  description,
  children,
}: {
  eyebrow: string;
  title: string;
  description: string;
  children?: ReactNode;
}) {
  return (
    <section className="border-b border-line bg-surface">
      <Container className="py-12 sm:py-14 lg:py-16">
        <span className="text-[0.7rem] font-semibold tracking-[0.1em] text-brand-600 dark:text-brand-400">
          {eyebrow}
        </span>
        <h1 className="mt-3 max-w-3xl text-balance font-display text-[2.15rem] font-bold leading-[1.1] tracking-[-0.035em] text-ink sm:text-[2.5rem]">
          {title}
        </h1>
        <p className="mt-4 max-w-2xl text-[0.95rem] leading-7 text-muted">{description}</p>
        {children ? <div className="mt-6">{children}</div> : null}
      </Container>
    </section>
  );
}
