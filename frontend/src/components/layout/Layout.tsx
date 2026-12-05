import { Suspense, useEffect } from 'react';
import { Outlet, useLocation } from 'react-router-dom';
import { Header } from './Header';
import { Footer } from './Footer';
import { CookieConsent } from '../CookieConsent';
import { RouteProgress } from '../ui/PageLoader';
import { RouteErrorBoundary } from '../ui/RouteErrorBoundary';
import { documentTitle } from '../../lib/pageTitle';

function ScrollManager() {
  const location = useLocation();

  useEffect(() => {
    if (location.hash) {
      const element = document.getElementById(location.hash.slice(1));
      if (element) {
        window.requestAnimationFrame(() => {
          element.scrollIntoView({ behavior: 'smooth', block: 'start' });
        });
        return;
      }
    }
    window.scrollTo({ top: 0, behavior: 'auto' });
  }, [location.pathname, location.hash]);

  return null;
}

function TitleManager() {
  const { pathname } = useLocation();
  useEffect(() => {
    document.title = documentTitle(pathname);
  }, [pathname]);
  return null;
}

export function Layout() {
  const location = useLocation();
  const isAccountPage = location.pathname.startsWith('/account');

  return (
    <div className="flex min-h-screen flex-col bg-canvas">
      <a
        href="#main-content"
        className="sr-only z-[80] rounded bg-brand-500 px-4 py-2 text-sm font-semibold text-white focus:not-sr-only focus:fixed focus:left-3 focus:top-3"
      >
        Skip to content
      </a>
      <ScrollManager />
      <TitleManager />
      <Header />
      <main id="main-content" className="flex-1" tabIndex={-1}>
        <RouteErrorBoundary resetKey={location.pathname}>
          <Suspense fallback={<RouteProgress />}>
            <Outlet />
          </Suspense>
        </RouteErrorBoundary>
      </main>
      {!isAccountPage && <Footer />}
      <CookieConsent />
    </div>
  );
}
