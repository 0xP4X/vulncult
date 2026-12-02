import { Link, useLocation } from 'react-router-dom';
import { Container } from '../components/ui/Container';
import { ButtonLink } from '../components/ui/Button';

const destinations = [
  { to: '/#scanner', label: 'Run a scan', body: 'Check a site you are authorized to test.' },
  { to: '/docs', label: 'Documentation', body: 'Method, modules, API and MCP.' },
  { to: '/intelligence', label: 'Advisory catalog', body: 'CVE, KEV and EPSS intelligence.' },
  { to: '/account', label: 'Your workspace', body: 'Reports, findings and settings.' },
];

/** In-scope pages inside a dashed boundary; the requested path sits outside it. */
function OutOfScope() {
  const inside = [
    [70, 58],
    [112, 44],
    [96, 92],
    [140, 82],
    [60, 106],
  ];
  return (
    <svg viewBox="0 0 260 150" className="mx-auto w-64" fill="none" aria-hidden="true">
      <rect x="20" y="16" width="160" height="118" rx="10" stroke="var(--brand-400)" strokeDasharray="5 5" strokeWidth="1.5" />
      <text x="30" y="32" fontSize="9" fill="var(--muted)">in scope</text>
      {inside.map(([x, y], i) => (
        <circle key={i} cx={x} cy={y} r="7" fill="var(--brand-100)" stroke="var(--brand-500)" strokeWidth="1.5" />
      ))}
      <path d="M150 82 L214 74" stroke="var(--line-strong)" strokeDasharray="2 4" />
      <circle cx="222" cy="72" r="16" fill="color-mix(in srgb, var(--severity-high) 14%, var(--surface))" stroke="var(--severity-high)" strokeWidth="1.5" />
      <text x="222" y="75.5" textAnchor="middle" fontSize="9" fontWeight="600" fill="var(--severity-high)">
        404
      </text>
    </svg>
  );
}

export function NotFoundPage() {
  const { pathname } = useLocation();
  return (
    <section className="py-16 sm:py-20">
      <Container className="max-w-2xl text-center">
        <OutOfScope />
        <h1 className="mt-6 text-balance font-display text-[1.75rem] font-semibold leading-tight text-ink sm:text-[2rem]">
          This page is out of scope.
        </h1>
        <p className="mx-auto mt-3 max-w-md text-[0.9rem] leading-6 text-muted">
          Nothing lives at <code className="break-all rounded-sm bg-surface-soft px-1.5 py-0.5 font-mono text-[0.82rem] text-ink">{pathname}</code>.
          It may have moved, or the link has a typo.
        </p>
        <ButtonLink to="/" size="md" className="mt-6">
          Go to the homepage
        </ButtonLink>
        <ul className="mt-10 grid gap-3 text-left sm:grid-cols-2">
          {destinations.map((item) => (
            <li key={item.to}>
              <Link
                to={item.to}
                className="block rounded-md border border-line bg-surface px-4 py-3 transition hover:border-brand-300"
              >
                <span className="text-[0.85rem] font-semibold text-ink">{item.label}</span>
                <span className="mt-0.5 block text-[0.76rem] text-muted">{item.body}</span>
              </Link>
            </li>
          ))}
        </ul>
      </Container>
    </section>
  );
}
