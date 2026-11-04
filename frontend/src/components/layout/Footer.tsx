import { Link } from 'react-router-dom';
import { ShieldCheck } from '@phosphor-icons/react';
import { openCookieSettings } from '../CookieConsent';
import { Container } from '../ui/Container';
import { Mark } from '../ui/Mark';

const columns = [
  {
    title: 'Platform',
    links: [
      { label: 'Vulnerability scanner', to: '/#scanner' },
      { label: 'Module catalog', to: '/modules' },
      { label: 'How it works', to: '/modules#how' },
      { label: 'Vulnerability intelligence', to: '/intelligence' },
      { label: 'Scan history', to: '/history' },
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
    <footer className="bg-navy-900 text-white/70">
      <Container>
        <div className="grid gap-12 py-14 lg:grid-cols-[1.35fr_repeat(3,1fr)] lg:gap-10">
          <div className="max-w-sm">
            <Mark variant="lock" className="h-14 w-14 text-white" title="VulnCult" />
            <p className="mt-5 text-sm leading-7 text-white/60">
              Vulnerability assessment for authorized systems.
            </p>
            <div className="mt-6 inline-flex items-center gap-2 rounded border border-white/10 bg-white/[0.04] px-3 py-1.5 text-[0.72rem] font-semibold text-white/70">
              <ShieldCheck className="h-3.5 w-3.5 text-emerald-400" />
              Authorized testing only
            </div>
          </div>

          {columns.map((column) => (
            <div key={column.title}>
              <h3 className="text-[0.72rem] font-bold tracking-[0.08em] text-white/60">
                {column.title}
              </h3>
              <ul className="mt-4 space-y-2.5">
                {column.links.map((link) => (
                  <li key={link.label}>
                    <Link
                      to={link.to}
                      className="text-sm text-white/60 transition-colors hover:text-white"
                    >
                      {link.label}
                    </Link>
                  </li>
                ))}
              </ul>
            </div>
          ))}
        </div>

        <div className="flex flex-col gap-3 border-t border-white/10 py-6 text-[0.75rem] text-white/60 sm:flex-row sm:items-center sm:justify-between">
          <div className="flex flex-wrap items-center gap-x-4 gap-y-2">
            <span>&copy; 2026 VulnCult.com. All rights reserved.</span>
            <button
              type="button"
              onClick={openCookieSettings}
              className="text-white/60 underline underline-offset-2 transition hover:text-white"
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
