import { Compass } from '@phosphor-icons/react';
import { Link } from 'react-router-dom';
import { Container } from '../components/ui/Container';
import { ButtonLink } from '../components/ui/Button';

export function NotFoundPage() {
  return (
    <section className="py-24">
      <Container className="flex flex-col items-center text-center">
        <span className="flex h-14 w-14 items-center justify-center rounded-md bg-brand-50 text-brand-600 dark:bg-white/5 dark:text-brand-300">
          <Compass size={26} aria-hidden="true" />
        </span>
        <p className="mt-6 text-[0.7rem] font-bold tracking-[0.04em] text-brand-600 dark:text-brand-400">
          404
        </p>
        <h1 className="mt-2 font-display text-3xl font-bold tracking-tight text-ink sm:text-4xl">
          This page is out of scope.
        </h1>
        <p className="mt-3 max-w-md text-[0.95rem] leading-7 text-muted">
          The requested page does not exist. Return to the assessment console or review the
          documentation.
        </p>
        <div className="mt-7 flex flex-wrap justify-center gap-2.5">
          <ButtonLink to="/" size="md">
            Return home
          </ButtonLink>
          <Link
            to="/docs"
            className="inline-flex h-11 items-center justify-center rounded border border-line bg-surface px-5 text-sm font-semibold text-ink transition hover:border-brand-200 hover:bg-brand-50"
          >
            Browse documentation
          </Link>
        </div>
      </Container>
    </section>
  );
}
