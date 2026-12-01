import { Suspense, useEffect, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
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
import { AuthPanel } from '../../components/auth/AuthPanel';
import { DashboardIcon, type DashboardIconName } from '../../components/account/DashboardIcon';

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

function AccountSkeleton() {
  // Mirrors the signed-in shell so the page settles in place instead of
  // flashing a full-screen loader.
  return (
    <section className="py-6 sm:py-8" role="status" aria-busy="true" aria-label="Loading your workspace">
      <Container>
        <div className="grid gap-6 lg:grid-cols-[220px_minmax(0,1fr)] lg:gap-8">
          <div className="hidden space-y-4 lg:block" aria-hidden="true">
            <div className="skeleton h-[74px] rounded-sm" />
            <div className="space-y-2 px-1">
              {Array.from({ length: 9 }).map((_, i) => (
                <div key={i} className="skeleton h-3.5 rounded-sm" style={{ width: `${55 + ((i * 17) % 35)}%` }} />
              ))}
            </div>
          </div>
          <SectionSkeleton />
        </div>
      </Container>
    </section>
  );
}

function SectionSkeleton() {
  return (
    <div className="min-w-0 space-y-4" aria-hidden="true">
      <div className="skeleton h-6 w-48 rounded-sm" />
      <div className="skeleton h-4 w-80 max-w-full rounded-sm" />
      <div className="grid gap-3 sm:grid-cols-3">
        <div className="skeleton h-24 rounded-sm" />
        <div className="skeleton h-24 rounded-sm" />
        <div className="skeleton h-24 rounded-sm" />
      </div>
      <div className="skeleton h-64 rounded-sm" />
    </div>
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

  if (session.isLoading) return <AccountSkeleton />;
  if (!authenticated) return <AuthPanel next={next} />;
  if (account.isLoading) return <AccountSkeleton />;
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
              <div className="rounded-sm border border-line bg-surface px-3 py-2.5">
                <p className="truncate text-[0.8rem] font-semibold text-ink">{data.user.name}</p>
                <p className="truncate text-[0.74rem] text-muted">{data.user.email}</p>
                <div className="mt-2 flex items-center justify-between gap-2 border-t border-line pt-2">
                  <span className="text-[0.74rem] text-muted">Plan</span>
                  <span className="text-[0.74rem] font-semibold text-ink">{planName}</span>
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
                              'flex items-center gap-2.5 rounded-sm px-3 py-1.5 text-[0.78rem] font-medium transition-colors',
                              isActive
                                ? 'bg-brand-50 text-brand-700 dark:bg-white/[0.06] dark:text-brand-300'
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
                  <div className="mb-3 rounded-sm border border-line bg-surface-soft/60 p-3">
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

          <div className="min-w-0">
            <nav
              className="mb-5 flex gap-1 overflow-x-auto rounded-sm border border-line bg-surface p-1 lg:hidden"
              aria-label="Account"
            >
              {flatNavigation.map((item) => (
                <NavLink
                  key={item.to}
                  to={item.to}
                  end={'end' in item ? item.end : undefined}
                  className={({ isActive }) =>
                    cn(
                      'flex shrink-0 items-center gap-1.5 rounded-sm px-3 py-1.5 text-[0.78rem] font-medium transition-colors',
                      isActive
                        ? 'bg-brand-50 text-brand-700 dark:bg-white/[0.06] dark:text-brand-300'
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
              <div className="mb-4 rounded-sm border border-amber-200 bg-amber-50/60 px-4 py-3 dark:border-amber-500/25 dark:bg-amber-500/[0.07]">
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
              <div className="mb-4 rounded-sm border border-red-200 bg-red-50/60 px-4 py-3 dark:border-red-500/25 dark:bg-red-500/[0.07]">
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

            <Suspense fallback={<SectionSkeleton />}>
              <Outlet
                context={{
                  account: data,
                  refresh: () => queryClient.invalidateQueries({ queryKey: ['account'] }),
                } satisfies AccountContextValue}
              />
            </Suspense>
          </div>
        </div>
      </Container>
    </section>
  );
}
