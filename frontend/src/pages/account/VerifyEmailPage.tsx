import { useEffect, useRef } from 'react';
import { useMutation, useQueryClient } from '@tanstack/react-query';
import { Link, useSearchParams } from 'react-router-dom';
import { api } from '../../lib/api';
import { asSentence } from '../../lib/utils';
import { Spinner } from '../../components/ui/Spinner';
import { ButtonLink } from '../../components/ui/Button';
import { AuthShell } from '../../components/auth/AuthShell';

export function VerifyEmailPage() {
  const [searchParams] = useSearchParams();
  const token = searchParams.get('token') ?? '';
  const attempted = useRef(false);
  const queryClient = useQueryClient();
  const verify = useMutation({
    mutationFn: () => api.verifyEmail(token),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ['account'] });
    },
  });

  useEffect(() => {
    if (!token || attempted.current) return;
    attempted.current = true;
    verify.mutate();
  }, [token, verify]);

  const state = !token ? 'missing' : verify.isSuccess ? 'verified' : verify.isError ? 'failed' : 'pending';

  return (
    <AuthShell>
      <div className="text-center" aria-live="polite">
        <StatusMark state={state} />
        <h1 className="mt-4 text-[1.2rem] font-semibold text-ink">
          {state === 'verified'
            ? 'Email confirmed'
            : state === 'pending'
              ? 'Confirming your email…'
              : state === 'missing'
                ? 'Open the link from your email'
                : 'This link did not work'}
        </h1>
        <p className="mx-auto mt-2 max-w-sm text-[0.85rem] leading-6 text-muted">
          {state === 'verified'
            ? 'Account recovery is protected and every feature is unlocked.'
            : state === 'pending'
              ? 'This takes a moment.'
              : state === 'missing'
                ? 'This page confirms your address from the link we emailed. You can send a new link from your account.'
                : `${verify.error instanceof Error ? asSentence(verify.error.message) : 'The link may have expired or already been used.'} Send a new link from your account.`}
        </p>
        {state === 'pending' ? null : (
          <div className="mt-6 flex flex-wrap justify-center gap-3">
            <ButtonLink to="/account" size="sm">
              {state === 'verified' ? 'Go to your workspace' : 'Open your account'}
            </ButtonLink>
            {state === 'verified' ? null : (
              <Link to="/" className="inline-flex items-center px-2 text-[0.8rem] font-medium text-muted hover:text-ink">
                Back to home
              </Link>
            )}
          </div>
        )}
      </div>
    </AuthShell>
  );
}

function StatusMark({ state }: { state: 'missing' | 'verified' | 'failed' | 'pending' }) {
  if (state === 'pending') {
    return (
      <span className="mx-auto flex size-12 items-center justify-center rounded-full bg-surface-soft" role="status" aria-label="Confirming">
        <Spinner />
      </span>
    );
  }
  const ok = state === 'verified';
  return (
    <svg viewBox="0 0 48 48" className="mx-auto size-12" aria-hidden="true">
      <circle cx="24" cy="24" r="22" fill={ok ? 'var(--brand-100)' : 'var(--surface-soft)'} />
      <rect x="12" y="15" width="24" height="18" rx="2" fill="var(--surface)" stroke={ok ? 'var(--brand-500)' : 'var(--line-strong)'} strokeWidth="1.5" />
      <path d="M12.8 16l11.2 9 11.2-9" fill="none" stroke={ok ? 'var(--brand-500)' : 'var(--line-strong)'} strokeWidth="1.5" strokeLinejoin="round" />
      {ok ? (
        <g className="mr-mark">
          <circle cx="35" cy="33" r="7" fill="var(--status-pass)" />
          <path d="M31.8 33l2.2 2.2 4.2-4.4" fill="none" stroke="#fff" strokeWidth="1.75" strokeLinecap="round" strokeLinejoin="round" />
        </g>
      ) : (
        <g>
          <circle cx="35" cy="33" r="7" fill="var(--severity-medium)" />
          <path d="M35 29.5v4M35 36.2v.3" stroke="#fff" strokeWidth="1.75" strokeLinecap="round" />
        </g>
      )}
    </svg>
  );
}
