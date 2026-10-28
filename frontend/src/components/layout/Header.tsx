import { useEffect, useState } from 'react';
import { useLocation, useNavigate } from 'react-router-dom';
import { useQuery } from '@tanstack/react-query';
import { List, MagnifyingGlass, X } from '@phosphor-icons/react';
import { api } from '../../lib/api';
import { cn } from '../../lib/utils';
import { ButtonLink } from '../ui/Button';
import { Container } from '../ui/Container';
import { Logo } from '../ui/Logo';
import { ThemeToggle } from '../ThemeToggle';

const primaryNavigation = [
  { label: 'Scanner', to: '/#scanner' },
  { label: 'Intelligence', to: '/intelligence' },
  { label: 'History', to: '/history' },
  { label: 'Pricing', to: '/pricing' },
  { label: 'Docs', to: '/docs' },
];

function isActivePath(to: string, pathname: string) {
  if (to === '/#scanner') return pathname === '/' || pathname === '';
  if (to === '/intelligence') return pathname.startsWith('/intelligence');
  if (to === '/history') return pathname.startsWith('/history') || pathname.startsWith('/runs');
  if (to === '/docs') return pathname.startsWith('/docs') || pathname.startsWith('/mcp');
  if (to === '/pricing') return pathname.startsWith('/pricing') || pathname.startsWith('/checkout');
  return pathname === to;
}

function navLinkClass(active: boolean) {
  return cn(
    'relative flex h-[46px] items-center px-1 text-[0.82rem] font-medium transition-colors',
    'after:absolute after:inset-x-0 after:bottom-0 after:h-[3px] after:transition-colors',
    active ? 'text-white after:bg-lime' : 'text-white/60 hover:text-white after:bg-transparent',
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
    <header className="sticky top-0 z-50 bg-navy-900">
      <Container className="grid h-[46px] grid-cols-[auto_1fr_auto] items-center gap-6 sm:gap-8">
        <a href="/" className="inline-flex items-center gap-3 shrink-0" aria-label="VulnCult home">
          <Logo tone="light" />
        </a>

        <nav className="hidden items-center justify-self-center gap-6 lg:flex xl:gap-8" aria-label="Primary">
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

        <div className="flex items-center justify-self-end gap-2">
          <form
            onSubmit={submitSearch}
            className="hidden items-center gap-2 rounded-sm border border-white/15 bg-white/[0.06] px-2.5 h-8 focus-within:border-lime/60 md:flex"
            role="search"
          >
            <MagnifyingGlass className="h-3.5 w-3.5 text-white/50" aria-hidden="true" />
            <input
              value={query}
              onChange={(event) => setQuery(event.target.value)}
              placeholder="Search reports"
              aria-label="Search assessment reports"
              className="w-36 bg-transparent text-[0.78rem] text-white placeholder:text-white/60 outline-none lg:w-44"
            />
          </form>
          <ThemeToggle />
          <a
            href="/account"
            className="hidden max-w-[150px] truncate px-2 py-1 text-[0.78rem] font-medium text-white/70 hover:text-white md:inline-flex"
          >
            {account?.name || 'Sign in'}
          </a>
          <ButtonLink
            to="/#scanner"
            size="sm"
            className="border border-lime bg-lime text-navy-900 hover:bg-lime/85"
          >
            New scan
          </ButtonLink>
          <button
            type="button"
            className="inline-flex h-8 w-8 items-center justify-center rounded-sm border border-white/15 bg-white/[0.06] text-white transition hover:bg-white/10 lg:hidden"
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
            className="fixed inset-x-0 bottom-0 top-[46px] z-40 cursor-default bg-navy-900/60 lg:hidden"
            aria-label="Dismiss navigation menu"
            onClick={() => setOpen(false)}
          />
          <div
            id="mobile-navigation"
            className="absolute inset-x-0 top-full z-50 max-h-[calc(100vh-46px)] overflow-y-auto border-t border-white/10 bg-navy-900 lg:hidden"
          >
            <Container className="py-4">
              <form
                onSubmit={submitSearch}
                className="flex items-center gap-2 rounded-sm border border-white/15 bg-white/[0.06] px-3 h-10"
                role="search"
              >
                <MagnifyingGlass className="h-4 w-4 text-white/50" aria-hidden="true" />
                <input
                  value={query}
                  onChange={(event) => setQuery(event.target.value)}
                  placeholder="Search reports"
                  aria-label="Search assessment reports"
                  className="w-full bg-transparent text-[0.85rem] text-white placeholder:text-white/60 outline-none"
                />
              </form>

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
                          ? 'bg-white/10 text-white'
                          : 'text-white/70 hover:bg-white/[0.06] hover:text-white',
                      )}
                      aria-current={active ? 'page' : undefined}
                      onClick={() => setOpen(false)}
                    >
                      {item.label}
                    </a>
                  );
                })}
              </div>

              <div className="mt-4 grid gap-2 border-t border-white/10 pt-4 sm:grid-cols-2">
                <a
                  href="/account"
                  className="inline-flex h-10 items-center justify-center rounded-sm border border-white/20 bg-white/[0.06] px-4 text-[0.85rem] font-semibold text-white transition hover:bg-white/10"
                  onClick={() => setOpen(false)}
                >
                  {account ? 'Account' : 'Sign in'}
                </a>
                <ButtonLink
                  to="/#scanner"
                  size="md"
                  className="border border-lime bg-lime text-navy-900 hover:bg-lime/85"
                  onClick={() => setOpen(false)}
                >
                  New scan
                </ButtonLink>
              </div>
            </Container>
          </div>
        </>
      ) : null}
    </header>
  );
}
