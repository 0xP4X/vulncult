import { useState, type FormEvent } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { useMutation } from '@tanstack/react-query';
import { api } from '../../lib/api';
import { asSentence } from '../../lib/utils';
import { Button, ButtonLink } from '../../components/ui/Button';
import { AuthShell } from '../../components/auth/AuthShell';
import { Field, FormAlert, PasswordField } from '../../components/auth/AuthFields';

export function PasswordResetPage() {
  const [params] = useSearchParams();
  const uid = params.get('uid') ?? '';
  const token = params.get('token') ?? '';
  return uid && token ? <ChooseNewPassword uid={uid} token={token} /> : <RequestReset />;
}

function RequestReset() {
  const [email, setEmail] = useState('');
  const [submitted, setSubmitted] = useState(false);
  const request = useMutation({ mutationFn: (value: string) => api.requestPasswordReset(value) });

  const emailError = submitted && !/^\S+@\S+\.\S+$/.test(email.trim()) ? 'Enter the email address for your account.' : null;

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setSubmitted(true);
    if (!/^\S+@\S+\.\S+$/.test(email.trim())) return;
    request.mutate(email.trim());
  }

  if (request.isSuccess) {
    return (
      <AuthShell>
        <h1 className="text-[1.2rem] font-semibold text-ink">Check your inbox</h1>
        <p className="mt-2 text-[0.85rem] leading-6 text-muted">
          If <span className="font-medium text-ink">{email.trim()}</span> belongs to an account, a reset link is on its
          way. It works once and expires after a short time. Check spam if it has not arrived in a few minutes.
        </p>
        <div className="mt-6 flex flex-wrap items-center gap-3">
          <ButtonLink to="/account" size="sm">
            Back to sign in
          </ButtonLink>
          <button
            type="button"
            onClick={() => {
              request.reset();
              setSubmitted(false);
            }}
            className="text-[0.8rem] font-medium text-muted hover:text-ink"
          >
            Use a different email
          </button>
        </div>
      </AuthShell>
    );
  }

  return (
    <AuthShell>
      <h1 className="text-[1.2rem] font-semibold text-ink">Reset your password</h1>
      <p className="mt-1.5 text-[0.85rem] leading-6 text-muted">
        Enter the email on your account and we will send a single-use reset link.
      </p>
      <form className="mt-6 space-y-4" onSubmit={submit} noValidate>
        <Field
          label="Email"
          type="email"
          value={email}
          onChange={(event) => setEmail(event.target.value)}
          autoComplete="email"
          inputMode="email"
          autoFocus
          error={emailError}
        />
        {request.error instanceof Error ? <FormAlert>{asSentence(request.error.message)}</FormAlert> : null}
        <Button type="submit" className="w-full" disabled={request.isPending}>
          {request.isPending ? 'Sending link…' : 'Send reset link'}
        </Button>
      </form>
      <Link to="/account" className="mt-5 inline-block text-[0.8rem] font-medium text-muted hover:text-ink">
        Back to sign in
      </Link>
    </AuthShell>
  );
}

function ChooseNewPassword({ uid, token }: { uid: string; token: string }) {
  const [password, setPassword] = useState('');
  const [confirm, setConfirm] = useState('');
  const [submitted, setSubmitted] = useState(false);
  const update = useMutation({ mutationFn: () => api.confirmPasswordReset(uid, token, password) });

  const passwordError = submitted && password.length < 12 ? 'Use at least 12 characters.' : null;
  const confirmError =
    (submitted || confirm.length >= password.length) && confirm && confirm !== password
      ? 'This does not match the new password.'
      : submitted && !confirm
        ? 'Enter the new password again.'
        : null;

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setSubmitted(true);
    if (password.length < 12 || confirm !== password) return;
    update.mutate();
  }

  if (update.isSuccess) {
    return (
      <AuthShell>
        <h1 className="text-[1.2rem] font-semibold text-ink">Password updated</h1>
        <p className="mt-2 text-[0.85rem] leading-6 text-muted">
          Sign in with your new password. Any other sessions on this account have been signed out.
        </p>
        <ButtonLink to="/account" size="sm" className="mt-6">
          Sign in
        </ButtonLink>
      </AuthShell>
    );
  }

  return (
    <AuthShell>
      <h1 className="text-[1.2rem] font-semibold text-ink">Choose a new password</h1>
      <p className="mt-1.5 text-[0.85rem] leading-6 text-muted">
        Other signed-in sessions will be signed out when you save it.
      </p>
      <form className="mt-6 space-y-4" onSubmit={submit} noValidate>
        <PasswordField
          label="New password"
          value={password}
          onChange={(event) => setPassword(event.target.value)}
          autoComplete="new-password"
          autoFocus
          meter
          hint="At least 12 characters. A short sentence works well."
          error={passwordError}
        />
        <PasswordField
          label="Confirm new password"
          value={confirm}
          onChange={(event) => setConfirm(event.target.value)}
          autoComplete="new-password"
          error={confirmError}
        />
        {update.error instanceof Error ? (
          <FormAlert>
            {asSentence(update.error.message)}{' '}
            <Link to="/reset-password" className="font-semibold text-brand-600 hover:underline dark:text-brand-400">
              Request a new link
            </Link>
          </FormAlert>
        ) : null}
        <Button type="submit" className="w-full" disabled={update.isPending}>
          {update.isPending ? 'Saving…' : 'Save new password'}
        </Button>
      </form>
    </AuthShell>
  );
}
