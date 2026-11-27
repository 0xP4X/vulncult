import { useEffect, useRef, useState } from 'react';
import { useMutation } from '@tanstack/react-query';
import { Link, useSearchParams } from 'react-router-dom';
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
  const pending = !verified && !invalid && !error;

  return (
    <section className="py-12 sm:py-16">
      <Container className="max-w-md">
        <div className="rounded-sm border border-line bg-surface p-6 text-center sm:p-8">
          {pending ? (
            <div className="mb-4 flex justify-center" role="status" aria-label="Verifying email">
              <Spinner />
            </div>
          ) : null}
          <h1 className="text-[1.2rem] font-semibold tracking-normal text-ink">
            {verified ? 'Email verified' : invalid || error ? 'Verification failed' : 'Verifying your email'}
          </h1>
          <p className="mx-auto mt-2 max-w-md text-[0.85rem] leading-5 text-muted">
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
              <ButtonLink to="/account" size="sm">
                Go to account
              </ButtonLink>
            ) : (
              <>
                <ButtonLink to="/account" size="sm" variant="secondary">
                  Account settings
                </ButtonLink>
                <Link
                  to="/"
                  className="inline-flex items-center px-3 text-[0.8rem] font-medium text-muted hover:text-ink"
                >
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
