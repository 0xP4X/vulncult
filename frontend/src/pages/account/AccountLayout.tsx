import { Notice } from '../../components/ui/Notice';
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
import { DashboardIcon } from '../../components/account/DashboardIcon';
import { getNavigation } from './navigation';

export interface AccountContextValue {
  account: AccountResponse;
  refresh: () => Promise<unknown>;
}

export function useAccount() {
  return useOutletContext<AccountContextValue>();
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
        <Notice tone="error">Could not load your account. Refresh the page or sign in again.</Notice>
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
              <div className="flex items-center gap-3 rounded-md border border-line bg-surface p-3">
                <span
                  className="flex size-10 shrink-0 items-center justify-center rounded-full bg-brand-500 text-[0.85rem] font-semibold text-white dark:bg-brand-400 dark:text-[var(--navy-900)]"
                  aria-hidden="true"
                >
                  {(data.user.name || data.user.email).trim().split(/\s+/).slice(0, 2).map((part) => part[0]?.toUpperCase()).join('')}
                </span>
                <div className="min-w-0 flex-1">
                  <p className="truncate text-[0.82rem] font-semibold text-ink">{data.user.name || data.user.email}</p>
                  <p className="truncate text-[0.72rem] text-muted">{data.user.email}</p>
                  <span
                    className={cn(
                      'mt-1.5 inline-flex rounded-sm px-1.5 py-0.5 text-[0.66rem] font-semibold',
                      isFreePreview
                        ? 'bg-surface-soft text-muted-strong'
                        : 'bg-brand-50 text-brand-700 dark:bg-brand-500/15 dark:text-brand-300',
                    )}
                  >
                    {planName}
                  </span>
                </div>
              </div>

              <nav className="hidden lg:block" aria-label="Account">
                {navigation.map((group, groupIndex) => (
                  <div key={group.label} className={groupIndex ? 'mt-4' : ''}>
                    <p className="mb-1.5 px-3 text-[0.7rem] font-semibold text-muted">{group.label}</p>
                    <div className="space-y-0.5">
                      {group.items.map((item) => (
                        <NavLink
                          key={item.to}
                          to={item.to}
                          end={'end' in item ? item.end : undefined}
                          className={({ isActive }) =>
                            cn(
                              'relative flex items-center gap-2.5 rounded-sm px-3 py-1.5 text-[0.8rem] font-medium transition-colors',
                              isActive
                                ? 'bg-brand-50 text-brand-700 before:absolute before:inset-y-1.5 before:-left-px before:w-[3px] before:rounded-full before:bg-brand-500 dark:bg-white/[0.06] dark:text-brand-300 dark:before:bg-brand-400'
                                : 'text-muted hover:bg-surface-soft hover:text-ink',
                            )
                          }
                        >
                          {({ isActive }) => (
                            <>
                              <DashboardIcon name={item.icon} weight={isActive ? 'duotone' : 'regular'} className="h-4 w-4" />
                              {item.label}
                            </>
                          )}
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
                  {({ isActive }) => (
                    <>
                      <DashboardIcon name={item.icon} weight={isActive ? 'duotone' : 'regular'} className="h-3.5 w-3.5" />
                      {item.label}
                    </>
                  )}
                </NavLink>
              ))}
            </nav>

            {!data.user.email_verified ? (
              <Notice
                tone="warning"
                className="mb-4"
                title="Confirm your email address"
                action={
                  <Button
                    size="sm"
                    variant="secondary"
                    disabled={resendVerification.isPending}
                    onClick={() => resendVerification.mutate()}
                  >
                    {resendVerification.isPending ? 'Sending…' : 'Resend link'}
                  </Button>
                }
              >
                {verificationNotice ||
                  `We sent a link to ${data.user.email}. Confirming protects account recovery and unlocks every feature.`}
              </Notice>
            ) : null}

            {pastDue ? (
              <Notice
                tone="error"
                className="mb-4"
                title="Business payment failed"
                action={
                  <ButtonLink to="/account/billing" variant="secondary" size="sm">
                    Review billing
                  </ButtonLink>
                }
              >
                {data.entitlements.subscriber
                  ? 'Update your payment details to keep full access.'
                  : 'Full access is paused until the outstanding payment is resolved.'}
              </Notice>
            ) : null}

            {data.invitations?.length && !location.pathname.startsWith('/account/organization') ? (
              <Notice
                tone="info"
                className="mb-4"
                title={
                  data.invitations.length === 1
                    ? `${data.invitations[0].organization.name} invited you to join their team`
                    : `You have ${data.invitations.length} team invitations`
                }
                action={
                  <ButtonLink to="/account/organization" variant="secondary" size="sm">
                    Review
                  </ButtonLink>
                }
              >
                Joining gives you the team’s plan and shared reports.
              </Notice>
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
