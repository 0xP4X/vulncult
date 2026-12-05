/** Browser-tab titles per route, so history, tabs and screen readers name each page. */
const TITLES: Record<string, string> = {
  '/': 'Vulnerability scanning with evidence',
  '/modules': 'Modules',
  '/pricing': 'Pricing',
  '/contact-sales': 'Contact sales',
  '/reset-password': 'Reset password',
  '/verify-email': 'Verify email',
  '/account': 'Overview',
  '/account/new': 'New assessment',
  '/account/reports': 'Reports',
  '/account/findings': 'Findings',
  '/account/assets': 'Assets',
  '/account/exceptions': 'Exceptions',
  '/account/schedules': 'Scheduled scans',
  '/account/audit': 'Audit log',
  '/account/billing': 'Billing',
  '/account/api': 'API access',
  '/account/settings': 'Settings',
  '/account/team': 'Team members',
  '/account/organization': 'Organization',
  '/history': 'Search reports',
  '/intelligence': 'Advisory catalog',
  '/docs': 'Documentation',
  '/mcp': 'MCP server',
  '/cli': 'Command line',
  '/legal': 'Legal',
  '/trust': 'Trust',
};

function humanize(slug: string): string {
  const text = decodeURIComponent(slug).replace(/[-_]+/g, ' ').trim();
  return text.charAt(0).toUpperCase() + text.slice(1);
}

export function titleForPath(pathname: string): string {
  const path = pathname.replace(/\/+$/, '') || '/';
  const exact = TITLES[path];
  if (exact) return exact;
  const [, section, rest] = path.split('/');
  if (section === 'intelligence' && rest) return decodeURIComponent(rest).toUpperCase();
  if (section === 'docs' && rest) return `${humanize(rest)} · Docs`;
  if (section === 'legal' && rest) return humanize(rest);
  if (section === 'runs' && rest) return 'Assessment report';
  if (section === 'verify' && rest) return 'Verify evidence';
  if (section === 'checkout' && rest) return 'Checkout';
  return 'Page not found';
}

export function documentTitle(pathname: string): string {
  const title = titleForPath(pathname);
  return pathname === '/' ? `VulnCult · ${title}` : `${title} · VulnCult`;
}
