import { useEffect, useState } from 'react';
import { useLocation, useNavigate } from 'react-router-dom';
import { useQuery } from '@tanstack/react-query';
import { api } from '../../lib/api';
import { cn } from '../../lib/utils';
import { ButtonLink } from '../ui/Button';
import { Container } from '../ui/Container';
import { Logo } from '../ui/Logo';
import { ThemeToggle } from '../ThemeToggle';

const primaryNavigation = [
  { label: 'Scanner', to: '/#scanner' },
  { label: 'Intelligence', to: '/intelligence' },
  { label: 'CLI', to: '/cli' },
  { label: 'Pricing', to: '/pricing' },
  { label: 'Docs', to: '/docs' },
];

function isActivePath(to: string, pathname: string) {
  if (to === '/#scanner') return pathname === '/' || pathname === '';
  if (to === '/intelligence') return pathname.startsWith('/intelligence');
  if (to === '/cli') return pathname.startsWith('/cli');
  if (to === '/docs') return pathname.startsWith('/docs') || pathname.startsWith('/mcp');
  if (to === '/pricing') return pathname.startsWith('/pricing') || pathname.startsWith('/checkout');
  return pathname === to;
}

function navLinkClass(active: boolean) {
  return cn(
    'relative flex h-14 items-center px-1 text-[0.82rem] font-medium transition-colors',
    'after:absolute after:inset-x-0 after:bottom-0 after:h-px after:transition-colors',
    active ? 'text-ink after:bg-brand-fill' : 'text-muted hover:text-ink after:bg-transparent',
  );
}

export function Header() {
  const [open, setOpen] = useState(false);
  const [query, setQuery] = useState('');
  const location = useLocation();
  const navigate = useNavigate();
  const session = useQuery({
    queryKey: ['auth-session'],
    queryFn: api.authSession,
    retry: false,
    staleTime: 60_000,
  });
  const account = session.data?.authenticated ? session.data.user : null;
  const onScannerPage = location.pathname === '/';

  useEffect(() => {
    setOpen(false);
  }, [location.pathname, location.hash]);

  useEffect(() => {
    function onKeyDown(event: KeyboardEvent) {
      if (event.key === 'Escape') {
        setOpen(false);
      }
    }
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, []);

  function submitSearch(event: React.FormEvent) {
    event.preventDefault();
    const value = query.trim();
    if (!value) return;
    navigate(`/history?q=${encodeURIComponent(value)}`);
  }

  return (
    <header className="sticky top-0 z-50 border-b border-line bg-canvas/90 backdrop-blur-md">
      <Container className="grid h-14 grid-cols-[auto_1fr_auto] items-center gap-4 sm:gap-6">
        <a href="/" className="inline-flex items-center gap-2 shrink-0" aria-label="VulnCult home">
          <Logo tone="auto" />
        </a>

        <nav className="hidden items-center justify-center gap-6 lg:flex xl:gap-8" aria-label="Primary">
          {primaryNavigation.map((item) => {
            const active = isActivePath(item.to, location.pathname);
            return (
              <a
                key={item.label}
                href={item.to}
                className={navLinkClass(active)}
                aria-current={active ? 'page' : undefined}
              >
                {item.label}
              </a>
            );
          })}
        </nav>

        <div className="flex items-center justify-self-end gap-3">
          {account ? (
          <form
            onSubmit={submitSearch}
            className="hidden items-center gap-1.5 rounded-sm border border-line bg-surface/70 px-2.5 h-8 focus-within:border-brand-500/60 md:flex"
            role="search"
          >
            <input
              value={query}
              onChange={(event) => setQuery(event.target.value)}
              placeholder="Search reports"
              aria-label="Search assessment reports"
              className="w-32 bg-transparent text-[0.78rem] text-ink placeholder:text-muted outline-none lg:w-40"
            />
          </form>
          ) : null}
          <ThemeToggle />
          <a
            href="/account"
            title={account ? 'Your account' : undefined}
            aria-label={account ? `Account: ${account.name || account.email}` : 'Sign in'}
            className="hidden max-w-[170px] items-center gap-2 rounded-sm px-2 py-1 text-[0.78rem] font-medium text-muted hover:text-ink md:inline-flex"
          >
            {account ? (
              <span
                aria-hidden="true"
                className="inline-grid h-6 w-6 shrink-0 place-items-center rounded-full bg-brand-500 text-[0.68rem] font-semibold text-white"
              >
                {(account.name || account.email || '?').charAt(0).toUpperCase()}
              </span>
            ) : null}
            <span className="truncate">{account ? account.name || account.email : 'Sign in'}</span>
          </a>
          {account ? (
            location.pathname !== '/account/new' ? (
              <ButtonLink to="/account/new" size="sm" aria-label="New assessment">
                <span className="sm:hidden">New</span>
                <span className="hidden sm:inline">New assessment</span>
              </ButtonLink>
            ) : null
          ) : !onScannerPage ? (
            <ButtonLink to="/#scanner" size="sm" aria-label="Scan a site">
              <span className="sm:hidden">Scan</span>
              <span className="hidden sm:inline">Scan a site</span>
            </ButtonLink>
          ) : null}
          <button
            type="button"
            className="inline-flex h-8 items-center justify-center rounded-sm border border-line bg-surface/70 px-2 text-[0.72rem] font-medium text-muted transition hover:bg-surface-soft hover:text-ink lg:hidden"
            aria-label={open ? 'Close navigation' : 'Open navigation'}
            aria-expanded={open}
            aria-controls="mobile-navigation"
            onClick={() => setOpen((value) => !value)}
          >
            {open ? 'Close' : 'Menu'}
          </button>
        </div>
      </Container>

      {open ? (
        <>
          <button
            type="button"
            className="fixed inset-x-0 bottom-0 top-14 z-40 cursor-default bg-canvas/30 lg:hidden"
            aria-label="Dismiss navigation menu"
            onClick={() => setOpen(false)}
          />
          <div
            id="mobile-navigation"
            className="absolute inset-x-0 top-full z-50 max-h-[calc(100vh-3.5rem)] overflow-y-auto border-t border-line bg-canvas lg:hidden"
          >
            <Container className="py-4">
              {account ? (
              <form
                onSubmit={submitSearch}
                className="flex items-center gap-2 rounded-sm border border-line bg-surface/70 px-3 h-10"
                role="search"
              >
                <input
                  value={query}
                  onChange={(event) => setQuery(event.target.value)}
                  placeholder="Search reports"
                  aria-label="Search assessment reports"
                  className="w-full bg-transparent text-[0.85rem] text-ink placeholder:text-muted outline-none"
                />
              </form>
              ) : null}

              <div className="mt-3 grid gap-0.5">
                {primaryNavigation.map((item) => {
                  const active = isActivePath(item.to, location.pathname);
                  return (
                    <a
                      key={item.label}
                      href={item.to}
                      className={cn(
                        'rounded-sm px-3 py-2.5 text-[0.88rem] font-medium transition-colors',
                        active
                          ? 'bg-surface-soft text-ink'
                          : 'text-muted hover:bg-surface-soft hover:text-ink',
                      )}
                      aria-current={active ? 'page' : undefined}
                      onClick={() => setOpen(false)}
                    >
                      {item.label}
                    </a>
                  );
                })}
              </div>

              <div className="mt-4 grid gap-2 border-t border-line pt-4 sm:grid-cols-2">
                <a
                  href="/account"
                  className="inline-flex h-10 items-center justify-center rounded-sm border border-line bg-surface px-4 text-[0.85rem] font-semibold text-ink transition hover:bg-surface-soft"
                  onClick={() => setOpen(false)}
                >
                  {account ? 'Account' : 'Sign in'}
                </a>
              </div>
            </Container>
          </div>
        </>
      ) : null}
    </header>
  );
}
