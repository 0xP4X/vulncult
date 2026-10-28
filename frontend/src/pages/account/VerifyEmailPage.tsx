import { useEffect, useRef, useState } from 'react';
import { useMutation } from '@tanstack/react-query';
import { Link, useSearchParams } from 'react-router-dom';
import { CheckCircle, EnvelopeSimple, WarningCircle } from '@phosphor-icons/react';
import { api } from '../../lib/api';
import { Spinner } from '../../components/ui/Spinner';
import { ButtonLink } from '../../components/ui/Button';
import { Container } from '../../components/ui/Container';

export function VerifyEmailPage() {
  const [searchParams] = useSearchParams();
  const token = searchParams.get('token') ?? '';
  const attempted = useRef(false);
  const [verified, setVerified] = useState(false);
  const verify = useMutation({
    mutationFn: () => api.verifyEmail(token),
    onSuccess: () => setVerified(true),
  });

  useEffect(() => {
    if (!token || attempted.current) return;
    attempted.current = true;
    verify.mutate();
  }, [token, verify]);

  const error = verify.error instanceof Error ? verify.error.message : '';
  const invalid = !token;

  return (
    <section className="py-16 sm:py-24">
      <Container className="max-w-xl">
        <div className="rounded-lg border border-line bg-surface p-8 text-center shadow-card">
          <span
            className={`mx-auto flex h-12 w-12 items-center justify-center rounded-full ${
              verified
                ? 'bg-emerald-50 text-emerald-600 dark:bg-emerald-500/10 dark:text-emerald-300'
                : invalid || error
                  ? 'bg-amber-50 text-amber-600 dark:bg-amber-500/10 dark:text-amber-300'
                  : 'bg-brand-50 text-brand-600 dark:bg-brand-500/10 dark:text-brand-300'
            }`}
          >
            {verified ? (
              <CheckCircle className="h-6 w-6" weight="fill" />
            ) : invalid || error ? (
              <WarningCircle className="h-6 w-6" weight="fill" />
            ) : verify.isPending || token ? (
              <Spinner className="h-6 w-6 text-emerald-600" />
            ) : (
              <EnvelopeSimple className="h-6 w-6" />
            )}
          </span>
          <h1 className="mt-5 font-display text-2xl font-bold tracking-tight text-ink">
            {verified ? 'Email verified' : invalid || error ? 'Verification failed' : 'Verifying your email'}
          </h1>
          <p className="mx-auto mt-2 max-w-md text-[0.86rem] leading-6 text-muted">
            {verified
              ? 'Your email address is confirmed. You can now use every account feature.'
              : invalid
                ? 'This page needs a verification link. Open the link from your email, or request a new one from your account.'
                : error
                  ? error
                  : 'One moment while we confirm your email address.'}
          </p>
          <div className="mt-6 flex flex-wrap justify-center gap-2">
            {verified ? (
              <ButtonLink to="/account" size="sm">Go to account</ButtonLink>
            ) : (
              <>
                <ButtonLink to="/account" size="sm" variant="secondary">Account settings</ButtonLink>
                <Link to="/" className="inline-flex items-center px-3 text-[0.78rem] font-semibold text-muted hover:text-ink">
                  Back to home
                </Link>
              </>
            )}
          </div>
        </div>
      </Container>
    </section>
  );
}
