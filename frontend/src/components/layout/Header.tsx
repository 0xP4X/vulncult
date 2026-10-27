import { useEffect, useRef, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Link, useLocation } from 'react-router-dom';
import { ArrowRight, CaretDown, List, X } from '@phosphor-icons/react';
import { api } from '../../lib/api';
import { cn } from '../../lib/utils';
import { ButtonLink } from '../ui/Button';
import { Container } from '../ui/Container';
import { Logo } from '../ui/Logo';
import { ThemeToggle } from '../ThemeToggle';

const MCP_DOC_PATH = '/docs/06-AI-AND-MCP.md';

const primaryNavigation = [
  { label: 'Modules', to: '/modules' },
  { label: 'MCP', to: MCP_DOC_PATH },
  { label: 'Pricing', to: '/pricing' },
];

const resourceNavigation = [
  {
    label: 'Documentation',
    description: 'Deployment, module and API guides',
    to: '/docs',
  },
  {
    label: 'Intelligence',
    description: 'Tracked advisories and exploit signals',
    to: '/intelligence',
  },
  {
    label: 'Scan history',
    description: 'Reports stored for this browser',
    to: '/history',
  },
  {
    label: 'Trust center',
    description: 'Security, scope and responsible use',
    to: '/trust',
  },
];

function isActivePath(to: string, pathname: string) {
  if (to === MCP_DOC_PATH) return pathname === MCP_DOC_PATH;
  if (to === '/docs') return pathname.startsWith('/docs') && pathname !== MCP_DOC_PATH;
  if (to === '/history') return pathname.startsWith('/history') || pathname.startsWith('/runs');
  if (to === '/intelligence') return pathname.startsWith('/intelligence');
  if (to === '/account') return pathname.startsWith('/account');
  if (to === '/trust') return pathname.startsWith('/trust');
  return pathname === to;
}

function navLinkClass(active: boolean) {
  return cn(
    'relative flex items-center px-1 py-2 text-[0.84rem] font-semibold transition-colors',
    'after:absolute after:inset-x-0 after:bottom-0 after:h-[2px] after:rounded-full after:bg-transparent after:transition-colors',
    active
      ? 'text-ink after:bg-brand-500'
      : 'text-muted-strong hover:text-ink',
  );
}

export function Header() {
  const [open, setOpen] = useState(false);
  const [resourcesOpen, setResourcesOpen] = useState(false);
  const resourcesRef = useRef<HTMLDivElement>(null);
  const location = useLocation();
  const session = useQuery({
    queryKey: ['auth-session'],
    queryFn: api.authSession,
    retry: false,
    staleTime: 60_000,
  });
  const account = session.data?.authenticated ? session.data.user : null;
  const resourcesActive = resourceNavigation.some((item) =>
    isActivePath(item.to, location.pathname),
  );

  useEffect(() => {
    setOpen(false);
    setResourcesOpen(false);
  }, [location.pathname, location.hash]);

  useEffect(() => {
    function onKeyDown(event: KeyboardEvent) {
      if (event.key === 'Escape') {
        setOpen(false);
        setResourcesOpen(false);
      }
    }
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, []);

  useEffect(() => {
    if (!resourcesOpen) return;
    function onPointerDown(event: PointerEvent) {
      if (!resourcesRef.current?.contains(event.target as Node)) {
        setResourcesOpen(false);
      }
    }
    document.addEventListener('pointerdown', onPointerDown);
    return () => document.removeEventListener('pointerdown', onPointerDown);
  }, [resourcesOpen]);

  return (
    <header className="sticky top-0 z-50 border-b border-line bg-surface">
      <Container className="grid h-[68px] grid-cols-[auto_1fr_auto] items-center gap-6">
        <Logo />

        <nav className="hidden items-center justify-center gap-7 lg:flex" aria-label="Primary">
          {primaryNavigation.map((item) => {
            const active = isActivePath(item.to, location.pathname);
            return (
              <Link
                key={item.label}
                to={item.to}
                className={navLinkClass(active)}
                aria-current={active ? 'page' : undefined}
              >
                {item.label}
              </Link>
            );
          })}

          <div ref={resourcesRef} className="relative">
            <button
              type="button"
              className={navLinkClass(resourcesActive)}
              aria-expanded={resourcesOpen}
              aria-controls="resources-menu"
              aria-haspopup="true"
              onClick={() => setResourcesOpen((value) => !value)}
            >
              Resources
              <CaretDown
                className={cn(
                  'ml-1.5 h-3.5 w-3.5 transition-transform',
                  resourcesOpen && 'rotate-180',
                )}
                aria-hidden="true"
              />
            </button>

            {resourcesOpen ? (
              <div
                id="resources-menu"
                className="absolute left-0 top-full mt-3 w-[310px] rounded-md border border-line bg-surface p-2 shadow-card"
              >
                {resourceNavigation.map((item) => {
                  const active = isActivePath(item.to, location.pathname);
                  return (
                    <Link
                      key={item.label}
                      to={item.to}
                      className={cn(
                        'block rounded px-3 py-2.5 transition-colors',
                        active ? 'bg-brand-50 dark:bg-white/5' : 'hover:bg-surface-soft',
                      )}
                      aria-current={active ? 'page' : undefined}
                      onClick={() => setResourcesOpen(false)}
                    >
                      <span className="block text-[0.82rem] font-semibold text-ink">
                        {item.label}
                      </span>
                      <span className="mt-0.5 block text-[0.72rem] leading-5 text-muted">
                        {item.description}
                      </span>
                    </Link>
                  );
                })}
              </div>
            ) : null}
          </div>
        </nav>

        <div className="flex items-center justify-self-end gap-2">
          <ThemeToggle />
          <Link
            to="/account"
            className="hidden max-w-[150px] truncate rounded px-2.5 py-2 text-[0.8rem] font-semibold text-muted-strong transition-colors hover:text-ink md:inline-flex"
          >
            {account?.name || 'Sign in'}
          </Link>
          <span className="hidden h-5 w-px bg-line md:block" aria-hidden="true" />
          <ButtonLink to="/#scanner" className="hidden sm:inline-flex" size="sm">
            Start assessment
            <ArrowRight className="h-4 w-4" />
          </ButtonLink>
          <button
            type="button"
            className="inline-flex h-10 w-10 items-center justify-center rounded border border-line bg-surface text-ink transition hover:bg-surface-soft lg:hidden"
            aria-label={open ? 'Close navigation' : 'Open navigation'}
            aria-expanded={open}
            aria-controls="mobile-navigation"
            onClick={() => setOpen((value) => !value)}
          >
            {open ? <X className="h-5 w-5" /> : <List className="h-5 w-5" />}
          </button>
        </div>
      </Container>

      {open ? (
        <>
          <button
            type="button"
            className="fixed inset-x-0 bottom-0 top-[68px] z-40 cursor-default bg-navy-900/30 lg:hidden"
            aria-label="Dismiss navigation menu"
            onClick={() => setOpen(false)}
          />
          <div
            id="mobile-navigation"
            className="absolute inset-x-0 top-full z-50 max-h-[calc(100vh-68px)] overflow-y-auto border-b border-line bg-canvas shadow-card lg:hidden"
          >
            <Container className="py-5">
              <p className="px-3 text-[0.65rem] font-bold tracking-[0.04em] text-muted">
                Product
              </p>
              <div className="mt-2 grid gap-1">
                {primaryNavigation.map((item) => {
                  const active = isActivePath(item.to, location.pathname);
                  return (
                    <Link
                      key={item.label}
                      to={item.to}
                      className={cn(
                        'rounded px-3 py-2.5 text-[0.92rem] font-semibold transition-colors',
                        active
                          ? 'bg-brand-50 text-brand-700 dark:bg-white/5 dark:text-brand-300'
                          : 'text-muted-strong hover:bg-surface-soft hover:text-ink',
                      )}
                      aria-current={active ? 'page' : undefined}
                      onClick={() => setOpen(false)}
                    >
                      {item.label}
                    </Link>
                  );
                })}
              </div>

              <p className="mt-5 px-3 text-[0.65rem] font-bold tracking-[0.04em] text-muted">
                Resources
              </p>
              <div className="mt-2 grid gap-1">
                {resourceNavigation.map((item) => {
                  const active = isActivePath(item.to, location.pathname);
                  return (
                    <Link
                      key={item.label}
                      to={item.to}
                      className={cn(
                        'rounded px-3 py-2.5 text-[0.92rem] font-semibold transition-colors',
                        active
                          ? 'bg-brand-50 text-brand-700 dark:bg-white/5 dark:text-brand-300'
                          : 'text-muted-strong hover:bg-surface-soft hover:text-ink',
                      )}
                      aria-current={active ? 'page' : undefined}
                      onClick={() => setOpen(false)}
                    >
                      {item.label}
                    </Link>
                  );
                })}
              </div>

              <div className="mt-5 grid gap-2 border-t border-line pt-5 sm:grid-cols-2">
                <ButtonLink
                  to="/account"
                  variant="secondary"
                  size="md"
                  onClick={() => setOpen(false)}
                >
                  {account ? 'Account' : 'Sign in'}
                </ButtonLink>
                <ButtonLink to="/#scanner" size="md" onClick={() => setOpen(false)}>
                  Start assessment
                  <ArrowRight className="h-4 w-4" />
                </ButtonLink>
              </div>
            </Container>
          </div>
        </>
      ) : null}
    </header>
  );
}
