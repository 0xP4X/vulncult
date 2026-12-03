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
        { label: 'New assessment', to: '/account/new', icon: 'Scan' as DashboardIconName },
        { label: 'Reports', to: '/account/reports', icon: 'ClipboardText' as DashboardIconName },
        { label: 'Findings', to: '/account/findings', icon: 'ShieldWarning' as DashboardIconName },
        { label: 'Assets', to: '/account/assets', icon: 'Crosshair' as DashboardIconName },
        { label: 'Exceptions', to: '/account/exceptions', icon: 'ShieldSlash' as DashboardIconName },
        { label: 'Scheduled scans', to: '/account/schedules', icon: 'CalendarDots' as DashboardIconName },
        { label: 'Compliance', to: '/account/compliance', icon: 'SealCheck' as DashboardIconName },
      ],
    },
    {
      label: 'Team',
      items: hasOrganization
        ? [
            { label: 'Team members', to: '/account/team', icon: 'UsersThree' as DashboardIconName },
            { label: 'Organization', to: '/account/organization', icon: 'Buildings' as DashboardIconName },
          ]
        : [{ label: 'Create or join a team', to: '/account/organization', icon: 'Users' as DashboardIconName }],
    },
    {
      label: 'Integration',
      items: [{ label: 'API access', to: '/account/api', icon: 'PlugsConnected' as DashboardIconName }],
    },
    {
      label: 'Account',
      items: [
        { label: 'Billing', to: '/account/billing', icon: 'Receipt' as DashboardIconName },
        { label: 'Audit log', to: '/account/audit', icon: 'ClockCounterClockwise' as DashboardIconName },
        { label: 'Settings', to: '/account/settings', icon: 'GearSix' as DashboardIconName },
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
