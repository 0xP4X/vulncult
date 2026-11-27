import { useEffect, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { createPortal } from 'react-dom';
import {
  Link,
  NavLink,
  Outlet,
  useLocation,
  useNavigate,
  useOutletContext,
  useSearchParams,
} from 'react-router-dom';
import { api } from '../../lib/api';
import type { AccountResponse } from '../../lib/types';
import { cn, getPlanName } from '../../lib/utils';
import { Button, ButtonLink } from '../../components/ui/Button';
import { Container } from '../../components/ui/Container';
import { SecurityRadar } from '../../components/ui/SecurityRadar';
import { DashboardIcon, type DashboardIconName } from '../../components/account/DashboardIcon';

type Mode = 'login' | 'register';

export interface AccountContextValue {
  account: AccountResponse;
  refresh: () => Promise<unknown>;
}

export function useAccount() {
  return useOutletContext<AccountContextValue>();
}

function getNavigation(hasOrganization: boolean) {
  return [
    {
      label: 'Workspace',
      items: [
        { label: 'Overview', to: '/account', end: true, icon: 'Gauge' as DashboardIconName },
        { label: 'New assessment', to: '/account/new', icon: 'Plus' as DashboardIconName },
        { label: 'Reports', to: '/account/reports', icon: 'Files' as DashboardIconName },
        { label: 'Findings', to: '/account/findings', icon: 'Bug' as DashboardIconName },
        { label: 'Assets', to: '/account/assets', icon: 'Globe' as DashboardIconName },
        { label: 'Exceptions', to: '/account/exceptions', icon: 'SealCheck' as DashboardIconName },
        { label: 'Scheduled scans', to: '/account/schedules', icon: 'CalendarCheck' as DashboardIconName },
      ],
    },
    {
      label: 'Team',
      items: hasOrganization
        ? [
            { label: 'Team members', to: '/account/team', icon: 'Users' as DashboardIconName },
            { label: 'Organization', to: '/account/organization', icon: 'Buildings' as DashboardIconName },
          ]
        : [{ label: 'Create organization', to: '/account/organization', icon: 'Users' as DashboardIconName }],
    },
    {
      label: 'Integration',
      items: [{ label: 'API access', to: '/account/api', icon: 'Plugs' as DashboardIconName }],
    },
    {
      label: 'Account',
      items: [
        { label: 'Billing', to: '/account/billing', icon: 'CreditCard' as DashboardIconName },
        { label: 'Audit log', to: '/account/audit', icon: 'Scroll' as DashboardIconName },
        { label: 'Settings', to: '/account/settings', icon: 'Gear' as DashboardIconName },
      ],
    },
  ];
}

function FieldLabel({ children, htmlFor }: { children: React.ReactNode; htmlFor?: string }) {
  return (
    <label htmlFor={htmlFor} className="block text-[0.78rem] font-medium text-ink">
      {children}
    </label>
  );
}

const fieldClass =
  'mt-1.5 h-10 w-full rounded-lg border border-line bg-surface px-3 text-[0.82rem] text-ink outline-none transition placeholder:text-muted/70 focus:border-brand-400 focus:ring-2 focus:ring-brand-500/15';

function AuthPanel({ next }: { next: string }) {
  const [mode, setMode] = useState<Mode>('login');
  const [name, setName] = useState('');
  const [company, setCompany] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [consent, setConsent] = useState(false);
  const [error, setError] = useState('');
  const queryClient = useQueryClient();
  const navigate = useNavigate();

  const mutation = useMutation({
    mutationFn: () =>
      mode === 'login'
        ? api.login(email, password)
        : api.register({ name, email, company, password, consent }),
    onSuccess: () => {
      setError('');
      void queryClient.invalidateQueries({ queryKey: ['auth-session'] });
      void queryClient.invalidateQueries({ queryKey: ['account'] });
      if (!next) return;
      const destination = next.startsWith('/') && !next.startsWith('//') ? next : '/account';
      navigate(destination, { replace: true });
    },
    onError: (err) => setError(err instanceof Error ? err.message : 'Could not continue.'),
  });

  function submit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError('');
    mutation.mutate();
  }

  function switchMode(nextMode: Mode) {
    setMode(nextMode);
    setError('');
  }

  return (
    <section className="py-10 sm:py-14">
      <Container>
        <div className="mx-auto grid max-w-5xl overflow-hidden rounded-2xl border border-line bg-surface shadow-[var(--shadow-card)] lg:grid-cols-[0.92fr_1.08fr]">
          <aside className="dark relative hidden overflow-hidden bg-navy-900 p-8 lg:flex lg:flex-col lg:justify-between">
            <div className="hero-mesh absolute inset-0" aria-hidden="true" />
            <div className="hero-grid-lines absolute inset-0 opacity-60" aria-hidden="true" />
            <div className="relative">
              <span className="status-pill">
                <span className="glow-dot" />
                Secure workspace
              </span>
              <h2 className="mt-5 text-balance text-[1.6rem] font-semibold leading-tight text-white">
                Evidence-backed security, without the noise.
              </h2>
              <p className="mt-3 text-[0.84rem] leading-6 text-white/55">
                Sign in to keep reports, track posture across targets and unlock full evidence for
                your team.
              </p>
              <ul className="mt-7 space-y-3">
                {[
                  'Scope enforced before every request',
                  'Findings with observation and confidence',
                  'Scheduled scans and API access',
                ].map((item) => (
                  <li key={item} className="flex items-start gap-2.5 text-[0.8rem] leading-5 text-white/70">
                    <span className="mt-1 flex h-4 w-4 shrink-0 items-center justify-center rounded-full border border-emerald-300/30 bg-emerald-300/10 text-emerald-300">
                      <svg viewBox="0 0 16 16" className="h-2.5 w-2.5" fill="none" stroke="currentColor" strokeWidth="2">
                        <path d="m3.5 8 3 3 6-6" strokeLinecap="round" strokeLinejoin="round" />
                      </svg>
                    </span>
                    {item}
                  </li>
                ))}
              </ul>
            </div>
            <SecurityRadar className="relative mx-auto mt-8 w-full max-w-[260px] text-white/45" />
          </aside>

          <div className="p-6 sm:p-8">
            <div className="flex items-start justify-between gap-4">
              <div>
                <p className="eyebrow">{mode === 'login' ? 'Welcome back' : 'Get started'}</p>
                <h1 className="mt-1 text-[1.4rem] font-semibold tracking-[-0.03em] text-ink">
                  {mode === 'login' ? 'Sign in to your workspace' : 'Create your account'}
                </h1>
                <p className="mt-1.5 text-[0.8rem] leading-5 text-muted">
                  {mode === 'login'
                    ? 'Use the email and password on your account.'
                    : 'Start with a free preview or connect a paid plan.'}
                </p>
              </div>
              <button
                type="button"
                onClick={() => switchMode(mode === 'login' ? 'register' : 'login')}
                className="shrink-0 rounded-lg border border-line px-2.5 py-1.5 text-[0.72rem] font-semibold text-brand-600 transition hover:border-brand-300 hover:bg-brand-50 dark:text-brand-300 dark:hover:bg-brand-500/10"
              >
                {mode === 'login' ? 'Create account' : 'Sign in'}
              </button>
            </div>

            <div className="mt-6 space-y-4">
              <div className="grid gap-2 sm:grid-cols-2">
                <button
                  type="button"
                  className="inline-flex h-10 items-center justify-center gap-2 rounded-lg border border-line bg-surface px-3 text-[0.78rem] font-medium text-ink transition hover:border-line-strong hover:bg-surface-soft focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand-500"
                  disabled={mutation.isPending}
                >
                  <span className="flex h-4 w-4 items-center justify-center rounded-full bg-surface-soft font-mono text-[0.6rem] font-bold text-muted">G</span>
                  Continue with Google
                </button>
                <button
                  type="button"
                  className="inline-flex h-10 items-center justify-center gap-2 rounded-lg border border-line bg-surface px-3 text-[0.78rem] font-medium text-ink transition hover:border-line-strong hover:bg-surface-soft focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand-500"
                  disabled={mutation.isPending}
                >
                  <span className="flex h-4 w-4 items-center justify-center rounded-full bg-surface-soft font-mono text-[0.6rem] font-bold text-muted">GH</span>
                  Continue with GitHub
                </button>
              </div>

              <div className="relative">
                <div className="absolute inset-0 flex items-center">
                  <div className="w-full border-t border-line" />
                </div>
                <div className="relative flex justify-center text-[0.72rem]">
                  <span className="bg-surface px-2 text-muted">Or continue with email</span>
                </div>
              </div>

              <form className="space-y-4" onSubmit={submit}>
                <div
                  className={cn(
                    'space-y-4 transition-all duration-200 ease-out',
                    mode === 'register' ? 'max-h-96 opacity-100' : 'pointer-events-none -mt-4 max-h-0 opacity-0',
                  )}
                >
                  <div>
                    <FieldLabel htmlFor="auth-name">Name</FieldLabel>
                    <input
                      id="auth-name"
                      value={name}
                      onChange={(event) => setName(event.target.value)}
                      required={mode === 'register'}
                      autoComplete="name"
                      className={fieldClass}
                      disabled={mode !== 'register'}
                    />
                  </div>
                  <div>
                    <FieldLabel htmlFor="auth-company">Company (optional)</FieldLabel>
                    <input
                      id="auth-company"
                      value={company}
                      onChange={(event) => setCompany(event.target.value)}
                      autoComplete="organization"
                      className={fieldClass}
                      disabled={mode !== 'register'}
                    />
                  </div>
                </div>

                <div>
                  <FieldLabel htmlFor="auth-email">Work email</FieldLabel>
                  <input
                    id="auth-email"
                    type="email"
                    value={email}
                    onChange={(event) => setEmail(event.target.value)}
                    required
                    autoComplete="email"
                    className={fieldClass}
                  />
                </div>

                <div>
                  <div className="flex items-baseline justify-between gap-3">
                    <FieldLabel htmlFor="auth-password">Password</FieldLabel>
                    {mode === 'login' ? (
                      <Link
                        to="/reset-password"
                        className="text-[0.74rem] font-medium text-brand-600 hover:text-brand-700 dark:text-brand-300"
                      >
                        Forgot password?
                      </Link>
                    ) : null}
                  </div>
                  <input
                    id="auth-password"
                    type="password"
                    value={password}
                    onChange={(event) => setPassword(event.target.value)}
                    required
                    minLength={12}
                    autoComplete={mode === 'login' ? 'current-password' : 'new-password'}
                    className={fieldClass}
                  />
                  {mode === 'register' ? (
                    <p className="mt-1.5 text-[0.74rem] leading-5 text-muted">
                      Use at least 12 characters. A passphrase is ideal.
                    </p>
                  ) : null}
                </div>

                <div
                  className={cn(
                    'transition-all duration-200 ease-out',
                    mode === 'register' ? 'max-h-20 opacity-100' : 'pointer-events-none -mt-4 max-h-0 opacity-0',
                  )}
                >
                  <label className="flex items-start gap-2.5 text-[0.76rem] leading-5 text-muted">
                    <input
                      type="checkbox"
                      checked={consent}
                      onChange={(event) => setConsent(event.target.checked)}
                      className="mt-0.5 h-4 w-4 shrink-0 rounded border-line accent-brand-500"
                      disabled={mode !== 'register'}
                    />
                    <span>
                      I agree to the{' '}
                      <Link to="/legal/terms" className="font-medium text-brand-600 hover:text-brand-700">
                        Terms
                      </Link>{' '}
                      and{' '}
                      <Link to="/legal/privacy" className="font-medium text-brand-600 hover:text-brand-700">
                        Privacy Policy
                      </Link>
                      .
                    </span>
                  </label>
                </div>

                {error ? (
                  <p
                    role="alert"
                    className="rounded-lg border border-red-200 bg-red-50 px-3 py-2 text-[0.76rem] font-medium text-red-700 dark:border-red-500/25 dark:bg-red-500/10 dark:text-red-300"
                  >
                    {error}
                  </p>
                ) : null}

                <Button
                  type="submit"
                  className="h-10 w-full"
                  disabled={mutation.isPending || (mode === 'register' && !consent)}
                >
                  {mutation.isPending ? 'Please wait…' : mode === 'login' ? 'Sign in' : 'Create account'}
                </Button>
              </form>
            </div>

            <p className="mt-5 text-center text-[0.72rem] leading-5 text-muted">
              Scanning stays available without an account. Signing in saves reports and unlocks paid
              features.
            </p>
          </div>
        </div>
      </Container>
    </section>
  );
}

function AccountSkeleton() {
  const [visible, setVisible] = useState(true);

  useEffect(() => {
    const timer = setTimeout(() => setVisible(false), 800);
    return () => clearTimeout(timer);
  }, []);

  if (!visible) return null;

  return createPortal(
    <div
      className="fixed inset-0 z-[100] flex items-center justify-center bg-canvas"
      role="status"
      aria-label="Loading account dashboard"
    >
      <div className="breathing-dots" aria-hidden="true">
        <span className="dot" />
        <span className="dot" />
        <span className="dot" />
        <span className="dot" />
      </div>
    </div>,
    document.body,
  );
}

export function AccountLayout() {
  const [searchParams] = useSearchParams();
  const [verificationNotice, setVerificationNotice] = useState('');
  const location = useLocation();
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const next = searchParams.get('next') || '';
  const legacyTab = searchParams.get('tab');
  const session = useQuery({
    queryKey: ['auth-session'],
    queryFn: api.authSession,
    retry: 1,
    staleTime: 60_000,
  });
  const authenticated = Boolean(session.data?.authenticated);
  const account = useQuery({
    queryKey: ['account'],
    queryFn: api.account,
    enabled: authenticated,
    retry: false,
  });

  useEffect(() => {
    if (!authenticated) return;
    if (next.startsWith('/') && !next.startsWith('//')) {
      navigate(next, { replace: true });
      return;
    }
    if (legacyTab === 'billing' && !location.pathname.startsWith('/account/billing')) {
      const params = new URLSearchParams(searchParams);
      params.delete('tab');
      params.delete('next');
      const suffix = params.toString();
      navigate(`/account/billing${suffix ? `?${suffix}` : ''}`, { replace: true });
    }
  }, [authenticated, legacyTab, location.pathname, navigate, next, searchParams]);

  const logout = useMutation({
    mutationFn: api.logout,
    onSuccess: () => {
      void queryClient.clear();
      navigate('/account', { replace: true });
    },
  });

  const resendVerification = useMutation({
    mutationFn: api.resendEmailVerification,
    onSuccess: () => setVerificationNotice('Verification email sent. Check your inbox and spam folder.'),
    onError: (error) =>
      setVerificationNotice(
        error instanceof Error ? error.message : 'Could not send the verification email.',
      ),
  });

  if (session.isLoading) return createPortal(<AccountSkeleton />, document.body);
  if (!authenticated) return <AuthPanel next={next} />;
  if (account.isLoading) return createPortal(<AccountSkeleton />, document.body);
  if (account.isError || !account.data) {
    return (
      <Container className="py-12">
        <div className="mx-auto max-w-xl rounded-sm border border-red-200 bg-red-50 p-6 text-[0.82rem] font-medium text-red-700 dark:border-red-500/25 dark:bg-red-500/10 dark:text-red-300">
          Could not load your account. Refresh the page or sign in again.
        </div>
      </Container>
    );
  }

  const data = account.data;
  const planName = getPlanName(data);
  const pastDue = data.subscription?.status === 'past_due';
  const isFreePreview =
    !data.entitlements.subscriber && !data.entitlements.staff && planName === 'Free preview';
  const hasOrganization = !!data.organization;
  const navigation = getNavigation(hasOrganization);
  const flatNavigation = navigation.flatMap((group) => group.items);

  return (
    <section className="py-6 sm:py-8">
      <Container>
        <div className="grid gap-6 lg:grid-cols-[220px_minmax(0,1fr)] lg:gap-8">
          <aside className="min-w-0">
            <div className="space-y-4 lg:sticky lg:top-24">
              <div className="rounded-xl border border-line bg-surface p-3 shadow-[var(--shadow-soft)]">
                <div className="flex items-center gap-2.5">
                  <span className="flex h-9 w-9 shrink-0 items-center justify-center rounded-xl bg-gradient-to-br from-brand-500 to-brand-700 text-[0.8rem] font-semibold uppercase text-white shadow-sm">
                    {(data.user.name || data.user.email || 'V').charAt(0)}
                  </span>
                  <div className="min-w-0">
                    <p className="truncate text-[0.8rem] font-semibold text-ink">{data.user.name}</p>
                    <p className="truncate text-[0.72rem] text-muted">{data.user.email}</p>
                  </div>
                </div>
                <div className="mt-2.5 flex items-center justify-between gap-2 border-t border-line pt-2">
                  <span className="text-[0.72rem] text-muted">Plan</span>
                  <span className="rounded-full border border-brand-200/60 bg-brand-50 px-2 py-0.5 text-[0.68rem] font-semibold text-brand-700 dark:border-brand-500/25 dark:bg-brand-500/10 dark:text-brand-300">
                    {planName}
                  </span>
                </div>
              </div>

              <nav className="hidden lg:block" aria-label="Account">
                {navigation.map((group, groupIndex) => (
                  <div key={group.label} className={groupIndex ? 'mt-4' : ''}>
                    <p className="mb-1 px-3 text-[0.68rem] font-semibold text-muted">{group.label}</p>
                    <div className="space-y-0.5">
                      {group.items.map((item) => (
                        <NavLink
                          key={item.to}
                          to={item.to}
                          end={'end' in item ? item.end : undefined}
                          className={({ isActive }) =>
                            cn(
                              'flex items-center gap-2.5 rounded-lg px-3 py-2 text-[0.78rem] font-medium transition-colors',
                              isActive
                                ? 'bg-brand-50 text-brand-700 shadow-[inset_2px_0_0_var(--brand-500)] dark:bg-brand-500/10 dark:text-brand-300'
                                : 'text-muted hover:bg-surface-soft hover:text-ink',
                            )
                          }
                        >
                          {'icon' in item && item.icon ? <DashboardIcon name={item.icon} className="h-3.5 w-3.5" /> : null}
                          {item.label}
                        </NavLink>
                      ))}
                    </div>
                  </div>
                ))}
              </nav>

              <div className="hidden border-t border-line pt-3 lg:block">
                {isFreePreview ? (
                  <div className="mb-3 rounded-xl border border-line bg-surface-soft/60 p-3">
                    <p className="text-[0.78rem] font-semibold text-ink">Free preview</p>
                    <p className="mt-0.5 text-[0.74rem] leading-5 text-muted">
                      Full reports and API access from {data.checkout.price || 'GH₵29'}/mo.
                    </p>
                    <ButtonLink to="/checkout/business" size="sm" className="mt-2.5 w-full">
                      Upgrade
                    </ButtonLink>
                  </div>
                ) : null}
                <Button
                  variant="ghost"
                  size="sm"
                  className="w-full justify-start px-3 text-muted"
                  disabled={logout.isPending}
                  onClick={() => logout.mutate()}
                >
                  {logout.isPending ? 'Signing out…' : 'Sign out'}
                </Button>
              </div>
            </div>
          </aside>

          <main className="min-w-0">
            <nav
              className="mb-5 flex gap-1 overflow-x-auto rounded-xl border border-line bg-surface p-1 shadow-[var(--shadow-soft)] lg:hidden"
              aria-label="Account"
            >
              {flatNavigation.map((item) => (
                <NavLink
                  key={item.to}
                  to={item.to}
                  end={'end' in item ? item.end : undefined}
                  className={({ isActive }) =>
                    cn(
                      'flex shrink-0 items-center gap-1.5 rounded-lg px-3 py-1.5 text-[0.78rem] font-medium transition-colors',
                      isActive
                        ? 'bg-brand-50 text-brand-700 dark:bg-brand-500/10 dark:text-brand-300'
                        : 'text-muted hover:text-ink',
                    )
                  }
                >
                  {'icon' in item && item.icon ? <DashboardIcon name={item.icon} className="h-3.5 w-3.5" /> : null}
                  {item.label}
                </NavLink>
              ))}
            </nav>

            {!data.user.email_verified ? (
              <div className="mb-4 rounded-xl border border-amber-200 bg-amber-50/60 px-4 py-3 dark:border-amber-500/25 dark:bg-amber-500/[0.07]">
                <div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
                  <div className="flex items-start gap-2.5">
                    <DashboardIcon name="EnvelopeSimple" className="mt-0.5 h-4 w-4 text-muted" />
                    <div>
                      <p className="text-[0.82rem] font-semibold text-ink">Verify your email address</p>
                      <p className="mt-0.5 max-w-xl text-[0.78rem] leading-5 text-muted">
                        Confirm {data.user.email} to protect account recovery and unlock every feature.
                        {verificationNotice ? ` ${verificationNotice}` : ''}
                      </p>
                    </div>
                  </div>
                  <Button
                    size="sm"
                    variant="secondary"
                    disabled={resendVerification.isPending}
                    onClick={() => resendVerification.mutate()}
                  >
                    {resendVerification.isPending ? 'Sending…' : 'Resend link'}
                  </Button>
                </div>
              </div>
            ) : null}

            {pastDue ? (
              <div className="mb-4 rounded-xl border border-red-200 bg-red-50/60 px-4 py-3 dark:border-red-500/25 dark:bg-red-500/[0.07]">
                <div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
                  <div className="flex items-start gap-2.5">
                    <DashboardIcon name="WarningCircle" className="mt-0.5 h-4 w-4 text-muted" />
                    <div>
                      <p className="text-[0.82rem] font-semibold text-ink">Business payment failed</p>
                      <p className="mt-0.5 max-w-xl text-[0.78rem] leading-5 text-muted">
                        {data.entitlements.subscriber
                          ? 'Update your payment details to keep full access and avoid interruption.'
                          : 'Access is paused until the outstanding payment is resolved.'}
                      </p>
                    </div>
                  </div>
                  <ButtonLink to="/account/billing" variant="secondary" size="sm">
                    Review billing
                  </ButtonLink>
                </div>
              </div>
            ) : null}

            <Outlet
              context={{
                account: data,
                refresh: () => queryClient.invalidateQueries({ queryKey: ['account'] }),
              } satisfies AccountContextValue}
            />
          </main>
        </div>
      </Container>
    </section>
  );
}
