import { Link } from 'react-router-dom';
import { openCookieSettings } from '../CookieConsent';
import { Container } from '../ui/Container';
import { Logo } from '../ui/Logo';

const columns = [
  {
    title: 'Platform',
    links: [
      { label: 'Vulnerability scanner', to: '/#scanner' },
      { label: 'Module catalog', to: '/modules' },
      { label: 'How it works', to: '/modules#how' },
      { label: 'Vulnerability intelligence', to: '/intelligence' },
      { label: 'CLI for source code', to: '/cli' },
      { label: 'Assessment history', to: '/history' },
    ],
  },
  {
    title: 'Resources',
    links: [
      { label: 'Documentation', to: '/docs' },
      { label: 'Module reference', to: '/docs/module-reference' },
      { label: 'API reference', to: '/docs/api-reference' },
      { label: 'API access guide', to: '/docs/api-access' },
      { label: 'MCP integration', to: '/mcp' },
      { label: 'Responsible use', to: '/docs/responsible-use' },
      { label: 'Trust center', to: '/trust' },
      { label: 'Pricing', to: '/pricing' },
    ],
  },
  {
    title: 'Trust & legal',
    links: [
      { label: 'Terms of Service', to: '/legal/terms' },
      { label: 'Privacy Policy', to: '/legal/privacy' },
      { label: 'Cookie Policy', to: '/legal/cookies' },
      { label: 'Security', to: '/legal/security' },
      { label: 'Responsible disclosure', to: '/legal/disclosure' },
    ],
  },
];

export function Footer() {
  return (
    <footer className="border-t border-line bg-surface text-muted">
      <Container>
        <div className="grid gap-8 py-8 lg:grid-cols-[1.15fr_repeat(3,1fr)] lg:gap-8">
          <div className="max-w-xs">
            <Logo tone="auto" />
            <p className="mt-3 text-[0.78rem] leading-5 text-muted">
              Vulnerability assessment for authorized systems.
            </p>
          </div>

          {columns.map((column) => (
            <div key={column.title}>
              <h2 className="text-[0.75rem] font-semibold text-ink">
                {column.title}
              </h2>
              <ul className="mt-3 space-y-2">
                {column.links.map((link) => (
                  <li key={link.label}>
                    <Link
                      to={link.to}
                      className="text-[0.78rem] text-muted transition-colors hover:text-ink"
                    >
                      {link.label}
                    </Link>
                  </li>
                ))}
              </ul>
            </div>
          ))}
        </div>

        <div className="flex flex-col gap-2 border-t border-line py-4 text-[0.75rem] text-muted sm:flex-row sm:items-center sm:justify-between">
          <div className="flex flex-wrap items-center gap-x-4 gap-y-2">
            <span>&copy; 2026 VulnCult.com. All rights reserved.</span>
            <button
              type="button"
              onClick={openCookieSettings}
              className="text-muted underline underline-offset-2 transition hover:text-ink"
            >
              Cookie settings
            </button>
          </div>
          <span>Scan only systems you own or are explicitly authorized to test.</span>
        </div>
      </Container>
    </footer>
  );
}
