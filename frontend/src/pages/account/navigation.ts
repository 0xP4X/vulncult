import type { DashboardIconName } from '../../components/account/DashboardIcon';

export interface NavItem {
  label: string;
  to: string;
  icon: DashboardIconName;
  end?: boolean;
}

/** Account navigation, shared by the sidebar and page headers. */
export function getNavigation(hasOrganization: boolean): { label: string; items: NavItem[] }[] {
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

/** The nav item whose route best matches a path (longest prefix). */
export function navItemFor(pathname: string): NavItem | undefined {
  const items = [...getNavigation(true), ...getNavigation(false)].flatMap((group) => group.items);
  return items
    .filter((item) => (item.end ? pathname === item.to || pathname === `${item.to}/` : pathname.startsWith(item.to)))
    .sort((a, b) => b.to.length - a.to.length)[0];
}
