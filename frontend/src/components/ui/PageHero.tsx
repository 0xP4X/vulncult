import type { ReactNode } from 'react';
import { Container } from './Container';

export function PageHero({
  eyebrow,
  title,
  description,
  children,
}: {
  eyebrow?: string;
  title: string;
  description: string;
  children?: ReactNode;
}) {
  return (
    <section className="border-b border-line bg-surface">
      <Container className="py-8 sm:py-10">
        {eyebrow ? (
          <p className="text-[0.72rem] font-semibold text-muted">{eyebrow}</p>
        ) : null}
        <h1 className="mt-1 max-w-3xl text-balance font-display text-[1.5rem] font-bold leading-tight tracking-[-0.015em] text-ink sm:text-[1.75rem]">
          {title}
        </h1>
        <p className="mt-2 max-w-2xl text-[0.875rem] leading-6 text-muted">{description}</p>
        {children ? <div className="mt-4">{children}</div> : null}
      </Container>
    </section>
  );
}
