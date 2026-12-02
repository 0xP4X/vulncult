import type { OrganizationRole } from '../../lib/types';
import { cn } from '../../lib/utils';

export const fieldClass =
  'h-10 w-full rounded-sm border border-line bg-surface px-3 text-[0.85rem] text-ink outline-none transition focus:border-brand-400 focus:ring-2 focus:ring-brand-500/15 disabled:bg-surface-soft disabled:text-muted';

export const ROLES: OrganizationRole[] = ['owner', 'admin', 'member', 'viewer'];

export const roleInfo: Record<OrganizationRole, { label: string; can: string }> = {
  owner: { label: 'Owner', can: 'Everything, including billing, transferring ownership and deleting the organization. One per organization.' },
  admin: { label: 'Admin', can: 'Invite and remove members and viewers, edit the organization, run assessments.' },
  member: { label: 'Member', can: 'Run assessments and read every report the team creates.' },
  viewer: { label: 'Viewer', can: "Read the team's reports and findings. Can't run scans or change settings." },
};

/** Roles the current user may hand out. Owners: admin, member, viewer. Admins: member, viewer. */
export function grantableRoles(actor: OrganizationRole | null | undefined): OrganizationRole[] {
  if (actor === 'owner') return ['member', 'admin', 'viewer'];
  if (actor === 'admin') return ['member', 'viewer'];
  return [];
}

/** Whether the current user may change or remove someone with ``target`` role. */
export function canActOn(actor: OrganizationRole | null | undefined, target: OrganizationRole): boolean {
  if (target === 'owner') return false;
  if (actor === 'owner') return true;
  return actor === 'admin' && (target === 'member' || target === 'viewer');
}

/** Access level reads as weight: owner solid, admin tinted, member outlined, viewer quiet. */
export function RolePill({ role }: { role: OrganizationRole }) {
  return (
    <span
      className={cn(
        'inline-flex items-center whitespace-nowrap rounded-sm px-2 py-0.5 text-[0.72rem] font-semibold',
        role === 'owner' && 'bg-brand-500 text-white dark:bg-brand-400 dark:text-[var(--navy-900)]',
        role === 'admin' && 'border border-brand-300 bg-brand-50 text-brand-700 dark:border-brand-400/50 dark:bg-brand-400/15 dark:text-[var(--ink)]',
        role === 'member' && 'border border-line-strong text-muted-strong',
        role === 'viewer' && 'border border-dashed border-line-strong text-muted',
      )}
    >
      {roleInfo[role]?.label ?? role}
    </span>
  );
}

export function Avatar({ name, muted, size = 'md' }: { name: string; muted?: boolean; size?: 'md' | 'lg' }) {
  const initials = name.trim().split(/[\s@.]+/).filter(Boolean).slice(0, 2).map((part) => part[0]?.toUpperCase()).join('');
  const shades = ['var(--brand-500)', 'var(--brand-400)', 'var(--navy-700)', 'var(--brand-600)'];
  const shade = shades[[...name].reduce((sum, ch) => sum + ch.charCodeAt(0), 0) % shades.length];
  return (
    <span
      className={cn(
        'flex shrink-0 items-center justify-center font-semibold text-white',
        size === 'lg' ? 'size-12 rounded-md text-[1rem]' : 'size-9 rounded-full text-[0.75rem]',
        muted && 'opacity-50',
      )}
      style={{ background: shade }}
      aria-hidden="true"
    >
      {initials || '?'}
    </span>
  );
}
