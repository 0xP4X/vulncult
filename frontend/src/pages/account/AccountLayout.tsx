import { useEffect, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { createPortal } from 'react-dom';
import {
  ArrowRight,
  Bug,
  Building,
  CalendarCheck,
  CheckCircle,
  CreditCard,
  EnvelopeSimple,
  Files,
  Gauge,
  Gear,
  Globe,
  Key,
  GithubLogo,
  GoogleLogo,
  Plugs,
  Plus,
  Scroll,
  SealCheck,
  SignOut,
  Users,
  WarningCircle,
} from '@phosphor-icons/react';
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

type Mode = 'login' | 'register';

export interface AccountContextValue {
  account: AccountResponse;
  refresh: () => Promise<unknown>;
}

export function useAccount() {
  return useOutletContext<AccountContextValue>();
}

function getNavigation(hasOrganization: boolean) {
  const baseNavigation = [
    {
      label: 'Workspace',
      items: [
        { label: 'Overview', to: '/account', end: true, icon: Gauge },
        { label: 'New assessment', to: '/account/new', icon: Plus },
        { label: 'Reports', to: '/account/reports', icon: Files },
        { label: 'Findings', to: '/account/findings', icon: Bug },
        { label: 'Assets', to: '/account/assets', icon: Globe },
        { label: 'Exceptions', to: '/account/exceptions', icon: SealCheck },
        { label: 'Scheduled scans', to: '/account/schedules', icon: CalendarCheck },
      ],
    },
    {
      label: 'Team & Organization',
      items: hasOrganization
        ? [
            { label: 'Team members', to: '/account/team', icon: Users },
            { label: 'Organization settings', to: '/account/organization', icon: Building },
          ]
        : [
            { label: 'Create organization', to: '/account/organization', icon: Plus },
          ],
    },
    {
      label: 'Integration',
      items: [
        { label: 'Integration', to: '/account/api', icon: Plugs },
      ],
    },
    {
      label: 'Account',
      items: [
        { label: 'Billing', to: '/account/billing', icon: CreditCard },
        { label: 'Audit log', to: '/account/audit', icon: Scroll },
        { label: 'Settings', to: '/account/settings', icon: Gear },
      ],
    },
  ];
  return baseNavigation;
}

// flatNavigation is now computed dynamically in the render section

function FieldLabel({ children, htmlFor }: { children: React.ReactNode; htmlFor?: string }) {
  return (
    <label htmlFor={htmlFor} className="block text-[0.8125rem] font-medium text-ink">
      {children}
    </label>
  );
}

const fieldClass =
  'mt-1.5 h-10 w-full rounded border border-line bg-surface px-3 text-[0.875rem] text-ink outline-none transition focus:border-brand-400 focus:ring-4 focus:ring-brand-500/10';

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

  function AuthIllustration() {
    return (
      <svg
        viewBox="0 0 500 500"
        className="w-full max-w-[400px] mx-auto"
        aria-hidden="true"
        role="img"
        style={{ color: 'var(--brand-500)' }}
      >
        <rect width="500" height="500" fill="transparent" />

        {/* VulnCult mark with built-in floating animation */}
        <g fill="none" stroke="currentColor" stroke-width="14" stroke-linejoin="miter" stroke-linecap="square">
          <path d="M70 70H430L250 430L165 295" />
          <path d="M70 70L155 185" />
          <path d="M155 185H335L250 355" />
          <animateTransform
            attributeName="transform"
            type="translate"
            values="0 0;0 -10;0 0;0 7;0 0"
            dur="3.2s"
            repeatCount="indefinite"
          />
        </g>
      </svg>
    );
  }

  return (
    <section className="py-10 sm:py-16">
      <Container>
        <div className="mx-auto grid max-w-[980px] gap-8 lg:grid-cols-[1fr_1.1fr] lg:gap-14">
          <div className="lg:pt-12 xl:pt-16 flex items-center justify-center min-h-[400px]">
            <AuthIllustration />
          </div>

          <div className="rounded-lg border border-line bg-surface p-6 sm:p-8 flex flex-col justify-center min-h-[420px]">
            <div className="flex items-start justify-between gap-4">
              <div>
                <h2 className="font-display text-[1.25rem] font-semibold tracking-tight text-ink">
                  {mode === 'login' ? 'Sign in' : 'Create your account'}
                </h2>
                <p className="mt-1 text-[0.875rem] leading-6 text-muted">
                  {mode === 'login'
                    ? 'Use the email and password on your account.'
                    : 'Start with a free preview or connect a paid plan.'}
                </p>
              </div>
              <button
                type="button"
                onClick={() => switchMode(mode === 'login' ? 'register' : 'login')}
                className="shrink-0 text-[0.8125rem] font-semibold text-brand-600 hover:text-brand-700 dark:text-brand-400"
              >
                {mode === 'login' ? 'Create account' : 'Sign in'}
              </button>
            </div>

            <div className="mt-6 space-y-4">
              <div className="grid gap-3 sm:grid-cols-2">
                <button
                  type="button"
                  className="inline-flex items-center justify-center gap-2.5 h-10 rounded border border-line bg-surface px-4 text-[0.875rem] font-medium text-ink transition hover:bg-surface-soft focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand-500"
                  disabled={mutation.isPending}
                >
                  <GoogleLogo className="h-5 w-5" />
                  <span>Continue with Google</span>
                </button>
                <button
                  type="button"
                  className="inline-flex items-center justify-center gap-2.5 h-10 rounded border border-line bg-surface px-4 text-[0.875rem] font-medium text-ink transition hover:bg-surface-soft focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand-500"
                  disabled={mutation.isPending}
                >
                  <GithubLogo className="h-5 w-5" />
                  <span>Continue with GitHub</span>
                </button>
              </div>

              <div className="relative">
                <div className="absolute inset-0 flex items-center">
                  <div className="w-full border-t border-line" />
                </div>
                <div className="relative flex justify-center text-sm">
                  <span className="bg-surface px-2 text-muted">Or continue with email</span>
                </div>
              </div>

              <form className="space-y-4" onSubmit={submit}>
                {/* Register-only fields - always rendered but hidden when not needed */}
                <div
                  className={cn(
                    'space-y-4 transition-all duration-200 ease-out',
                    mode === 'register' ? 'opacity-100 max-h-96' : 'opacity-0 max-h-0 pointer-events-none -mt-4'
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
                        className="text-[0.8125rem] font-medium text-brand-600 hover:text-brand-700 dark:text-brand-400"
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
                    <p className="mt-1.5 text-[0.8125rem] leading-5 text-muted">
                      Use at least 12 characters. A passphrase is ideal.
                    </p>
                  ) : null}
                </div>

                <div
                  className={cn(
                    'transition-all duration-200 ease-out',
                    mode === 'register' ? 'opacity-100 max-h-20' : 'opacity-0 max-h-0 pointer-events-none -mt-4'
                  )}
                >
                  <label className="flex items-start gap-2.5 text-[0.8125rem] leading-6 text-muted">
                    <input
                      type="checkbox"
                      checked={consent}
                      onChange={(event) => setConsent(event.target.checked)}
                      className="mt-1 h-4 w-4 shrink-0 rounded border-line accent-brand-500"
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
                    className="flex items-start gap-2 rounded border border-red-200 bg-red-50 px-3 py-2.5 text-[0.8125rem] font-medium text-red-700 dark:border-red-500/25 dark:bg-red-500/10 dark:text-red-300"
                  >
                    <WarningCircle className="mt-0.5 h-4 w-4 shrink-0" weight="fill" />
                    {error}
                  </p>
                ) : null}

                <Button
                  type="submit"
                  className="w-full"
                  disabled={mutation.isPending || (mode === 'register' && !consent)}
                >
                  {mutation.isPending
                    ? 'Please wait…'
                    : mode === 'login'
                      ? 'Sign in'
                      : 'Create account'}
                </Button>
              </form>
            </div>

            <p className="mt-5 text-center text-[0.8125rem] leading-6 text-muted">
              The scanner remains available without an account. Signing in only saves reports and
              unlocks paid account features.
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
      <svg
        viewBox="0 0 500 500"
        className="w-full max-w-[200px] mx-auto"
        aria-hidden="true"
        role="img"
        style={{ color: 'var(--brand-500)' }}
      >
        <defs>
          <clipPath id="scanline-clip">
            <rect x="45" y="45" width="410" height="410" />
          </clipPath>
        </defs>
        <rect width="500" height="500" fill="transparent" />
        <g fill="none" stroke="currentColor" stroke-width="14" stroke-dasharray="1400" stroke-dashoffset="1400" stroke-linejoin="miter" stroke-linecap="square">
          <path d="M70 70H430L250 430L165 295" />
          <path d="M70 70L155 185" />
          <path d="M155 185H335L250 355" />
          <animate attributeName="stroke-dashoffset" values="1400;0;0;1400" dur="4s" repeatCount="indefinite" />
        </g>
        <g clip-path="url(#scanline-clip)">
          <rect x="45" y="45" width="410" height="5" fill="currentColor">
            <animate attributeName="y" values="45;455;45" dur="2.8s" repeatCount="indefinite" />
          </rect>
          <rect x="45" y="10" width="410" height="70" fill="currentColor" opacity="0.07">
            <animate attributeName="y" values="10;420;10" dur="2.8s" repeatCount="indefinite" />
          </rect>
        </g>
      </svg>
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
    retry: false,
    staleTime: 0,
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
        <div className="mx-auto max-w-xl rounded-lg border border-red-200 bg-red-50 p-6 text-[0.875rem] font-medium text-red-700 dark:border-red-500/25 dark:bg-red-500/10 dark:text-red-300">
          Could not load your account. Refresh the page or sign in again.
        </div>
      </Container>
    );
  }

  const data = account.data;
  const planName = getPlanName(data);
  const pastDue = data.subscription?.status === 'past_due';
  const initial = data.user.name.trim().charAt(0).toUpperCase() || 'V';
  const isFreePreview =
    !data.entitlements.subscriber && !data.entitlements.staff && planName === 'Free preview';
  const hasOrganization = !!data.organization;
  const navigation = getNavigation(hasOrganization);
  const flatNavigation = navigation.flatMap((group) => group.items);

  return (
    <section className="py-6 sm:py-8">
      <Container>
        <div className="grid gap-6 lg:grid-cols-[240px_minmax(0,1fr)] lg:gap-8">
          <aside className="min-w-0">
            <div className="space-y-4 lg:sticky lg:top-24">
              <div className="rounded-lg border border-line bg-surface p-4">
                <div className="flex items-center gap-3">
                  <span className="flex h-9 w-9 shrink-0 items-center justify-center rounded-full bg-navy-900 text-[0.8125rem] font-semibold text-white">
                    {initial}
                  </span>
                  <div className="min-w-0">
                    <p className="truncate text-[0.875rem] font-semibold text-ink">{data.user.name}</p>
                    <p className="truncate text-[0.8125rem] text-muted">{data.user.email}</p>
                  </div>
                </div>

                <div className="mt-4 flex items-center justify-between gap-2 border-t border-line pt-3">
                  <span className="text-[0.8125rem] text-muted">Plan</span>
                  <span className="text-[0.8125rem] font-semibold text-ink">{planName}</span>
                </div>
              </div>

              <nav className="hidden lg:block" aria-label="Account">
                {navigation.map((group, groupIndex) => (
                  <div key={group.label} className={groupIndex ? 'mt-5' : ''}>
                    <p className="mb-1.5 px-3 text-[0.75rem] font-semibold text-muted">
                      {group.label}
                    </p>
                    <div className="space-y-0.5">
                      {group.items.map((item) => (
                        <NavLink
                          key={item.to}
                          to={item.to}
                          end={item.end}
                          className={({ isActive }) =>
                            cn(
                              'flex items-center gap-2.5 rounded px-3 py-2 text-[0.8125rem] font-medium transition-colors',
                              isActive
                                ? 'bg-brand-50 text-brand-700 dark:bg-white/[0.06] dark:text-brand-300'
                                : 'text-muted hover:bg-surface-soft hover:text-ink',
                            )
                          }
                        >
                          <item.icon className="h-4 w-4 shrink-0" weight={item.end ? 'fill' : 'regular'} />
                          {item.label}
                        </NavLink>
                      ))}
                    </div>
                  </div>
                ))}
              </nav>

              <div className="hidden border-t border-line pt-3 lg:block">
                {isFreePreview ? (
                  <div className="mb-3 rounded border border-line bg-surface-soft/60 p-3">
                    <p className="text-[0.8125rem] font-semibold text-ink">Free preview</p>
                    <p className="mt-0.5 text-[0.8125rem] leading-5 text-muted">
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
                  <SignOut className="h-4 w-4" />
                  {logout.isPending ? 'Signing out…' : 'Sign out'}
                </Button>
              </div>
            </div>
          </aside>

          <main className="min-w-0">
            <div className="mb-5 flex items-center justify-between gap-3">
              <p className="text-[0.8125rem] text-muted">
                Signed in as {data.user.name}
              </p>
              <Link
                to="/"
                className="text-[0.8125rem] font-medium text-muted transition hover:text-ink lg:hidden"
              >
                VulnCult.com
              </Link>
            </div>

            <nav
              className="mb-5 flex gap-1 overflow-x-auto rounded-lg border border-line bg-surface p-1 lg:hidden"
              aria-label="Account"
            >
              {flatNavigation.map((item) => (
                <NavLink
                  key={item.to}
                  to={item.to}
                  end={item.end}
                  className={({ isActive }) =>
                    cn(
                      'flex shrink-0 items-center gap-1.5 rounded px-3 py-2 text-[0.8125rem] font-medium transition-colors',
                      isActive
                        ? 'bg-brand-50 text-brand-700 dark:bg-white/[0.06] dark:text-brand-300'
                        : 'text-muted hover:text-ink',
                    )
                  }
                >
                  <item.icon className="h-3.5 w-3.5" weight="bold" />
                  {item.label}
                </NavLink>
              ))}
            </nav>

            {!data.user.email_verified ? (
              <div className="mb-4 rounded-lg border border-amber-200 bg-amber-50/60 px-4 py-3.5 dark:border-amber-500/25 dark:bg-amber-500/[0.07]">
                <div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
                  <div className="flex items-start gap-2.5">
                    <EnvelopeSimple className="mt-0.5 h-4 w-4 shrink-0 text-amber-600 dark:text-amber-300" weight="bold" />
                    <div>
                      <p className="text-[0.875rem] font-semibold text-ink">Verify your email address</p>
                      <p className="mt-0.5 max-w-xl text-[0.8125rem] leading-5 text-muted">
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
              <div className="mb-4 rounded-lg border border-red-200 bg-red-50/60 px-4 py-3.5 dark:border-red-500/25 dark:bg-red-500/[0.07]">
                <div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
                  <div className="flex items-start gap-2.5">
                    <WarningCircle className="mt-0.5 h-4 w-4 shrink-0 text-red-600 dark:text-red-300" weight="fill" />
                    <div>
                      <p className="text-[0.875rem] font-semibold text-ink">Business payment failed</p>
                      <p className="mt-0.5 max-w-xl text-[0.8125rem] leading-5 text-muted">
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
