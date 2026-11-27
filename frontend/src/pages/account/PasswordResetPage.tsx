import { useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { useMutation } from '@tanstack/react-query';
import { api } from '../../lib/api';
import { Button } from '../../components/ui/Button';
import { Container } from '../../components/ui/Container';

const fieldClass =
  'mt-1.5 h-10 w-full rounded-sm border border-line bg-surface px-3 text-[0.85rem] text-ink outline-none transition focus:border-brand-400 focus:ring-2 focus:ring-brand-500/15';

export function PasswordResetPage() {
  const [params] = useSearchParams();
  const uid = params.get('uid') ?? '';
  const token = params.get('token') ?? '';
  const confirming = Boolean(uid && token);
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [message, setMessage] = useState('');
  const [done, setDone] = useState(false);

  const requestReset = useMutation({
    mutationFn: () => api.requestPasswordReset(email.trim()),
    onSuccess: () => {
      setDone(true);
      setMessage('');
    },
    onError: (error) =>
      setMessage(error instanceof Error ? error.message : 'Could not send the reset email.'),
  });

  const confirmReset = useMutation({
    mutationFn: () => api.confirmPasswordReset(uid, token, password),
    onSuccess: () => {
      setDone(true);
      setMessage('');
    },
    onError: (error) =>
      setMessage(error instanceof Error ? error.message : 'Could not reset the password.'),
  });

  const mismatch = Boolean(confirmPassword) && password !== confirmPassword;
  const success = done;

  return (
    <section className="py-12 sm:py-16">
      <Container className="max-w-md">
        <div className="rounded-sm border border-line bg-surface p-6 sm:p-8">
          <h1 className="text-[1.2rem] font-semibold tracking-normal text-ink">
            {success ? 'Check your inbox' : confirming ? 'Choose a new password' : 'Reset your password'}
          </h1>
          {success ? (
            <div className="mt-4">
              <p className="text-[0.85rem] leading-5 text-muted">
                {confirming
                  ? 'Your password has been updated. You can now sign in with the new password.'
                  : 'If that email belongs to an account, a reset link has been sent. The link expires after a short time.'}
              </p>
              <Button className="mt-5" size="sm" onClick={() => window.location.assign('/account')}>
                Continue to sign in
              </Button>
            </div>
          ) : (
            <form
              className="mt-4 space-y-4"
              onSubmit={(event) => {
                event.preventDefault();
                setMessage('');
                if (confirming) {
                  if (password !== confirmPassword) return;
                  confirmReset.mutate();
                } else {
                  requestReset.mutate();
                }
              }}
            >
              <p className="text-[0.85rem] leading-5 text-muted">
                {confirming
                  ? 'Use at least 12 characters. Other signed-in sessions will be signed out.'
                  : 'Enter the email on your account and we will send a single-use reset link.'}
              </p>
              {confirming ? (
                <>
                  <label className="block">
                    <span className="text-[0.8rem] font-medium text-ink">New password</span>
                    <input
                      type="password"
                      value={password}
                      onChange={(event) => setPassword(event.target.value)}
                      required
                      minLength={12}
                      autoComplete="new-password"
                      className={fieldClass}
                    />
                  </label>
                  <label className="block">
                    <span className="text-[0.8rem] font-medium text-ink">Confirm new password</span>
                    <input
                      type="password"
                      value={confirmPassword}
                      onChange={(event) => setConfirmPassword(event.target.value)}
                      required
                      minLength={12}
                      autoComplete="new-password"
                      aria-invalid={mismatch}
                      className={fieldClass}
                    />
                  </label>
                  {mismatch ? (
                    <p role="alert" className="text-[0.8rem] font-medium text-red-700 dark:text-red-300">
                      New passwords do not match.
                    </p>
                  ) : null}
                </>
              ) : (
                <label className="block">
                  <span className="text-[0.8rem] font-medium text-ink">Work email</span>
                  <input
                    type="email"
                    value={email}
                    onChange={(event) => setEmail(event.target.value)}
                    required
                    autoComplete="email"
                    className={fieldClass}
                  />
                </label>
              )}
              {message ? (
                <p
                  role="alert"
                  className="rounded-sm border border-red-200 bg-red-50 px-3 py-2 text-[0.8rem] font-medium text-red-700 dark:border-red-500/25 dark:bg-red-500/10 dark:text-red-300"
                >
                  {message}
                </p>
              ) : null}
              <Button
                type="submit"
                className="w-full"
                disabled={requestReset.isPending || confirmReset.isPending || (confirming && mismatch)}
              >
                {requestReset.isPending || confirmReset.isPending
                  ? 'Please wait…'
                  : confirming
                    ? 'Update password'
                    : 'Send reset link'}
              </Button>
            </form>
          )}
          <Link
            to="/account"
            className="mt-5 inline-block text-[0.8rem] font-medium text-muted transition hover:text-ink"
          >
            Back to sign in
          </Link>
        </div>
      </Container>
    </section>
  );
}
