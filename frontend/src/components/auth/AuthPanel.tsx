import { useEffect, useId, useRef, useState, type FormEvent, type KeyboardEvent } from 'react';
import { useMutation, useQueryClient } from '@tanstack/react-query';
import { Link, useNavigate } from 'react-router-dom';
import { api, ApiError } from '../../lib/api';
import { asSentence, cn } from '../../lib/utils';
import { Button } from '../ui/Button';
import { Field, FormAlert, PasswordField } from './AuthFields';
import { AuthShell, type AuthAside } from './AuthShell';

type Mode = 'login' | 'register';

const destinationLabels: [string, string][] = [
  ['/checkout', 'checkout'],
  ['/account/billing', 'billing'],
  ['/account/api', 'API access'],
  ['/account/new', 'a new assessment'],
  ['/account/reports', 'your reports'],
  ['/account/team', 'your team'],
  ['/account/settings', 'settings'],
];

function safeNext(next: string) {
  return next.startsWith('/') && !next.startsWith('//') ? next : '';
}

export function AuthPanel({ next }: { next: string }) {
  const uid = useId();
  const [mode, setMode] = useState<Mode>('login');
  const [name, setName] = useState('');
  const [company, setCompany] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [consent, setConsent] = useState(false);
  const [submitted, setSubmitted] = useState(false);
  const queryClient = useQueryClient();
  const navigate = useNavigate();
  const firstField = useRef<HTMLInputElement>(null);

  const destination = safeNext(next);
  const destinationLabel = destinationLabels.find(([prefix]) => destination.startsWith(prefix))?.[1];

  const mutation = useMutation({
    mutationFn: () =>
      mode === 'login'
        ? api.login(email.trim(), password)
        : api.register({ name: name.trim(), email: email.trim(), company: company.trim(), password, consent }),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ['auth-session'] });
      void queryClient.invalidateQueries({ queryKey: ['account'] });
      if (destination) navigate(destination, { replace: true });
    },
  });

  useEffect(() => {
    firstField.current?.focus();
  }, [mode]);

  function switchMode(nextMode: Mode) {
    if (nextMode === mode) return;
    setMode(nextMode);
    setPassword('');
    setSubmitted(false);
    mutation.reset();
  }

  function onTabKey(event: KeyboardEvent<HTMLButtonElement>) {
    if (event.key === 'ArrowRight' || event.key === 'ArrowLeft') {
      event.preventDefault();
      switchMode(mode === 'login' ? 'register' : 'login');
    }
  }

  const registering = mode === 'register';
  const nameError = submitted && registering && !name.trim() ? 'Enter your name.' : null;
  const emailError = submitted && !/^\S+@\S+\.\S+$/.test(email.trim()) ? 'Enter the email address for your account.' : null;
  const passwordError =
    submitted && !password
      ? 'Enter your password.'
      : submitted && registering && password.length < 12
        ? 'Use at least 12 characters.'
        : null;
  const consentError = submitted && registering && !consent ? 'Accept the Terms and Privacy Policy to create an account.' : null;

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setSubmitted(true);
    const invalid = (registering && !name.trim()) || !/^\S+@\S+\.\S+$/.test(email.trim()) || !password || (registering && (password.length < 12 || !consent));
    if (invalid) return;
    mutation.mutate();
  }

  const serverError = mutation.error;
  const serverMessage =
    serverError instanceof ApiError && serverError.status === 429
      ? 'Too many attempts. Wait a minute, then try again.'
      : serverError instanceof Error
        ? asSentence(serverError.message)
        : null;

  const aside: AuthAside = registering
    ? {
        title: 'Keep every assessment in one place.',
        body: (
          <ul className="space-y-2">
            {[
              'Reports are saved to your account, not just this browser.',
              'Re-test a target in one click and compare runs.',
              'Business adds full evidence, exports, API keys and the MCP server.',
            ].map((point) => (
              <li key={point} className="flex gap-2.5">
                <span className="mt-[0.6rem] size-1.5 shrink-0 rounded-full bg-[#9bb8c8]" aria-hidden="true" />
                {point}
              </li>
            ))}
          </ul>
        ),
      }
    : {
        title: 'Pick up where you left off.',
        body: (
          <p>
            Your reports, findings and API keys are waiting. Scanning without an account still works; signing in keeps the
            results.
          </p>
        ),
      };

  return (
    <AuthShell aside={aside}>
      <div className="mb-6">
        <h1 className="text-[1.6rem] font-semibold leading-tight tracking-[-0.01em] text-ink">
          {registering ? 'Create your account' : 'Welcome back'}
        </h1>
        <p className="mt-1.5 text-[0.88rem] text-muted">
          {registering ? 'Free to start. No card needed.' : 'Sign in to your VulnCult account.'}
        </p>
      </div>
      {destinationLabel ? (
        <p className="mb-4 rounded-sm bg-surface-soft px-3 py-2 text-[0.75rem] text-muted">
          Sign in to continue to {destinationLabel}.
        </p>
      ) : null}

      <div role="tablist" aria-label="Account access" className="grid grid-cols-2 rounded-sm border border-line bg-surface-soft/60 p-1">
        {(['login', 'register'] as Mode[]).map((value) => (
          <button
            key={value}
            role="tab"
            type="button"
            id={`${uid}-tab-${value}`}
            aria-selected={mode === value}
            aria-controls={`${uid}-panel`}
            tabIndex={mode === value ? 0 : -1}
            onClick={() => switchMode(value)}
            onKeyDown={onTabKey}
            className={cn(
              'h-8 rounded-[3px] text-[0.8rem] font-semibold transition-colors',
              mode === value ? 'bg-surface text-ink shadow-soft' : 'text-muted hover:text-ink',
            )}
          >
            {value === 'login' ? 'Sign in' : 'Create account'}
          </button>
        ))}
      </div>

      <form
        id={`${uid}-panel`}
        role="tabpanel"
        aria-labelledby={`${uid}-tab-${mode}`}
        className="mt-6 space-y-4"
        onSubmit={submit}
        noValidate
      >
        {registering ? (
          <div className="grid gap-4 sm:grid-cols-2">
            <Field
              ref={firstField}
              label="Name"
              value={name}
              onChange={(event) => setName(event.target.value)}
              autoComplete="name"
              error={nameError}
            />
            <Field
              label="Company"
              value={company}
              onChange={(event) => setCompany(event.target.value)}
              autoComplete="organization"
              hint="Optional"
            />
          </div>
        ) : null}

        <Field
          ref={registering ? undefined : firstField}
          label="Email"
          type="email"
          value={email}
          onChange={(event) => setEmail(event.target.value)}
          autoComplete="email"
          inputMode="email"
          error={emailError}
        />

        <PasswordField
          label="Password"
          value={password}
          onChange={(event) => setPassword(event.target.value)}
          autoComplete={registering ? 'new-password' : 'current-password'}
          meter={registering}
          hint={registering ? 'At least 12 characters. A short sentence works well.' : undefined}
          error={passwordError}
          action={
            registering ? null : (
              <Link to="/reset-password" className="text-[0.75rem] font-medium text-brand-600 hover:underline dark:text-brand-400">
                Forgot password?
              </Link>
            )
          }
        />

        {registering ? (
          <div>
            <label className="flex cursor-pointer items-start gap-2.5 text-[0.8rem] leading-5 text-muted-strong">
              <input
                type="checkbox"
                checked={consent}
                onChange={(event) => setConsent(event.target.checked)}
                aria-invalid={Boolean(consentError)}
                className="mt-0.5 h-4 w-4 shrink-0 cursor-pointer rounded-sm border-line accent-brand-500"
              />
              <span>
                I agree to the{' '}
                <Link to="/legal/terms" className="font-medium text-brand-600 hover:underline dark:text-brand-400">
                  Terms
                </Link>{' '}
                and{' '}
                <Link to="/legal/privacy" className="font-medium text-brand-600 hover:underline dark:text-brand-400">
                  Privacy Policy
                </Link>
                .
              </span>
            </label>
            {consentError ? <p className="ml-6.5 mt-1 text-[0.75rem] text-[var(--severity-critical)]">{consentError}</p> : null}
          </div>
        ) : null}

        {serverMessage ? <FormAlert>{serverMessage}</FormAlert> : null}

        <Button type="submit" className="w-full" disabled={mutation.isPending}>
          {mutation.isPending ? (registering ? 'Creating account…' : 'Signing in…') : registering ? 'Create account' : 'Sign in'}
        </Button>

        {registering ? (
          <p className="text-center text-[0.72rem] leading-5 text-muted">
            We will email a link to confirm your address. You can scan while you wait.
          </p>
        ) : null}
      </form>
    </AuthShell>
  );
}
