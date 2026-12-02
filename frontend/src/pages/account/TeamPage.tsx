import { useState } from 'react';
import { useMutation, useQueryClient } from '@tanstack/react-query';
import { api } from '../../lib/api';
import type { OrganizationMember } from '../../lib/types';
import { cn } from '../../lib/utils';
import { Button, ButtonLink } from '../../components/ui/Button';
import { Card, EmptyState, PageHeader } from '../../components/account/Cards';
import { useAccount } from './AccountLayout';
import { AccountLoading } from './AccountLoading';
import { Notice } from '../../components/ui/Notice';
import { DashboardIcon } from '../../components/account/DashboardIcon';

type Mode = 'invite' | 'edit';

interface TeamPageProps {
  organization?: { id: string; name: string; slug: string; ownerId: string };
  memberships?: OrganizationMember[];
  currentUserId?: string;
  currentUserRole?: string;
}

export function TeamPage({ organization, memberships, currentUserId, currentUserRole }: TeamPageProps) {
  const { account } = useAccount();
  const [mode, setMode] = useState<Mode>('edit');
  const [email, setEmail] = useState('');
  const [role, setRole] = useState<'owner' | 'admin' | 'member' | 'viewer'>('member');
  const [editingId, setEditingId] = useState<string | null>(null);
  const [editingRole, setEditingRole] = useState<'owner' | 'admin' | 'member' | 'viewer'>('member');
  const [error, setError] = useState('');
  const queryClient = useQueryClient();

  const org = organization || account?.organization;
  const members = memberships || account?.memberships || [];
  const currentUser = currentUserId || account?.user.id;
  const userRole = currentUserRole || account?.membershipRole || 'member';

  const inviteMutation = useMutation({
    mutationFn: (data: { email: string; role: string }) =>
      api.post(`/api/organizations/${org?.id}/members`, { email: data.email, role: data.role }),
    onSuccess: () => {
      setEmail('');
      setRole('member');
      queryClient.invalidateQueries({ queryKey: ['organization', org?.id, 'members'] });
    },
    onError: (err) => setError(err instanceof Error ? err.message : 'Failed to invite member'),
  });

  const updateMutation = useMutation({
    mutationFn: (data: { id: string; role: string }) =>
      api.patch(`/api/organizations/${org?.id}/members/${data.id}`, { role: data.role }),
    onSuccess: () => {
      setEditingId(null);
      setEditingRole('member');
      queryClient.invalidateQueries({ queryKey: ['organization', org?.id, 'members'] });
    },
    onError: (err) => setError(err instanceof Error ? err.message : 'Failed to update member'),
  });

  const removeMutation = useMutation({
    mutationFn: (id: string) => api.delete(`/api/organizations/${org?.id}/members/${id}`),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['organization', org?.id, 'members'] });
    },
    onError: (err) => setError(err instanceof Error ? err.message : 'Failed to remove member'),
  });

  if (!account || !account.user) {
    return <AccountLoading label="Loading team" />;
  }

  const canManage = userRole === 'owner' || userRole === 'admin';

  if (!org) {
    return (
      <div className="space-y-5">
        <PageHeader title="Team members" description="Invite colleagues and decide what each of them can do." />
        <Card>
          <EmptyState art="team" title="Create an organization first" body="Teams live inside an organization. Create one, then invite people by email.">
            <ButtonLink to="/account/organization" size="sm">
              Create organization
            </ButtonLink>
          </EmptyState>
        </Card>
      </div>
    );
  }

  const active = members.filter((m) => m.status === 'active').length;
  const pending = members.filter((m) => m.status === 'pending').length;

  return (
    <div className="space-y-5">
      <PageHeader
        title="Team members"
        description={`${org.name}: ${active} active${pending ? `, ${pending} invited` : ''}.`}
        actions={
          canManage && mode !== 'invite' ? (
            <Button size="sm" onClick={() => setMode('invite')}>
              <DashboardIcon name="UserPlus" className="h-4 w-4" />
              Invite member
            </Button>
          ) : null
        }
      />

      {error ? <Notice tone="error">{error}</Notice> : null}

      <div className="grid gap-5 xl:grid-cols-[minmax(0,1fr)_17rem]">
        <Card>
          {mode === 'invite' && canManage ? (
            <form
              className="space-y-3 border-b border-line bg-surface-soft/50 p-4 sm:p-5"
              onSubmit={(event) => {
                event.preventDefault();
                if (email) inviteMutation.mutate({ email, role });
              }}
            >
              <p className="text-[0.85rem] font-semibold text-ink">Invite someone to {org.name}</p>
              <div className="grid gap-3 md:grid-cols-[minmax(0,1fr)_12rem]">
                <label className="block min-w-0">
                  <span className="text-[0.78rem] font-medium text-ink">Email address</span>
                  <input
                    type="email"
                    value={email}
                    onChange={(e) => setEmail(e.target.value)}
                    placeholder="colleague@company.com"
                    autoFocus
                    autoComplete="off"
                    className="mt-1 h-10 w-full rounded-sm border border-line bg-surface px-3 text-[0.85rem] text-ink outline-none transition focus:border-brand-400 focus:ring-2 focus:ring-brand-500/15"
                  />
                </label>
                <label className="block">
                  <span className="text-[0.78rem] font-medium text-ink">Role</span>
                  <select
                    value={role}
                    onChange={(e) => setRole(e.target.value as Role)}
                    className="mt-1 h-10 w-full rounded-sm border border-line bg-surface px-2.5 text-[0.85rem] text-ink outline-none focus:border-brand-400"
                  >
                    {(['member', 'admin', 'viewer', 'owner'] as Role[]).map((value) => (
                      <option key={value} value={value}>
                        {roleInfo[value].label}
                      </option>
                    ))}
                  </select>
                </label>
              </div>
              <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
                <p className="text-[0.76rem] text-muted">
                  <span className="font-medium text-muted-strong">{roleInfo[role].label}:</span> {roleInfo[role].can}
                </p>
                <div className="flex shrink-0 gap-2">
                  <Button type="button" variant="ghost" size="sm" onClick={() => setMode('edit')}>
                    Cancel
                  </Button>
                  <Button type="submit" size="sm" disabled={inviteMutation.isPending || !email}>
                    {inviteMutation.isPending ? 'Sending…' : 'Send invite'}
                  </Button>
                </div>
              </div>
            </form>
          ) : null}

          {members.length ? (
            <ul className="divide-y divide-line">
              {members.map((member) => {
                const you = member.userId === currentUser;
                const editing = editingId === member.id && canManage;
                return (
                  <li key={member.id} className="flex flex-wrap items-center gap-3 px-5 py-3.5">
                    <Avatar name={member.user.name || member.user.email} muted={member.status !== 'active'} />
                    <div className="min-w-0 flex-1">
                      <p className="truncate text-[0.85rem] font-medium text-ink">
                        {member.user.name || member.user.email}
                        {you ? <span className="ml-1.5 text-[0.72rem] font-normal text-muted">you</span> : null}
                      </p>
                      <p className="flex items-center gap-1.5 truncate text-[0.75rem] text-muted">
                        <span className="size-1.5 shrink-0 rounded-full" style={{ background: statusColor[member.status] ?? 'var(--line-strong)' }} aria-hidden="true" />
                        {member.status === 'pending' ? 'Invite sent' : member.status === 'revoked' ? 'Access removed' : 'Active'}
                        <span aria-hidden="true">·</span>
                        <span className="truncate">{member.user.email}</span>
                      </p>
                    </div>
                    {editing ? (
                      <select
                        value={editingRole}
                        onChange={(e) => setEditingRole(e.target.value as Role)}
                        aria-label={`Role for ${member.user.email}`}
                        className="h-8 rounded-sm border border-line bg-surface px-2 text-[0.8rem] text-ink outline-none focus:border-brand-400"
                      >
                        {(['owner', 'admin', 'member', 'viewer'] as Role[]).map((value) => (
                          <option key={value} value={value}>
                            {roleInfo[value].label}
                          </option>
                        ))}
                      </select>
                    ) : (
                      <RolePill role={member.role as Role} />
                    )}
                    {canManage && !you ? (
                      <div className="flex items-center gap-1">
                        {editing ? (
                          <>
                            <Button size="sm" variant="secondary" onClick={() => updateMutation.mutate({ id: member.id, role: editingRole })} disabled={updateMutation.isPending}>
                              Save
                            </Button>
                            <Button size="sm" variant="ghost" onClick={() => setEditingId(null)}>
                              Cancel
                            </Button>
                          </>
                        ) : (
                          <>
                            <Button
                              size="sm"
                              variant="ghost"
                              onClick={() => {
                                setEditingId(member.id);
                                setEditingRole(member.role as Role);
                              }}
                            >
                              Change role
                            </Button>
                            <button
                              type="button"
                              aria-label={`Remove ${member.user.email}`}
                              disabled={removeMutation.isPending}
                              onClick={() => {
                                if (window.confirm(`Remove ${member.user.email} from ${org.name}? They lose access immediately.`)) {
                                  removeMutation.mutate(member.id);
                                }
                              }}
                              className="flex size-8 items-center justify-center rounded-sm text-muted transition hover:bg-surface-soft hover:text-[var(--severity-critical)]"
                            >
                              <DashboardIcon name="Trash" className="h-4 w-4" />
                            </button>
                          </>
                        )}
                      </div>
                    ) : null}
                  </li>
                );
              })}
            </ul>
          ) : (
            <EmptyState art="team" title="Just you so far" body="Invite colleagues by email. They join once they accept.">
              {canManage ? (
                <Button size="sm" onClick={() => setMode('invite')}>
                  Invite member
                </Button>
              ) : null}
            </EmptyState>
          )}
        </Card>

        <Card className="h-fit p-5">
          <p className="text-[0.85rem] font-semibold text-ink">What each role can do</p>
          <ul className="mt-3 space-y-3">
            {(['owner', 'admin', 'member', 'viewer'] as Role[]).map((value) => (
              <li key={value}>
                <RolePill role={value} />
                <p className="mt-1 text-[0.75rem] leading-5 text-muted">{roleInfo[value].can}</p>
              </li>
            ))}
          </ul>
        </Card>
      </div>
    </div>
  );
}

type Role = 'owner' | 'admin' | 'member' | 'viewer';

const roleInfo: Record<Role, { label: string; can: string }> = {
  owner: { label: 'Owner', can: 'Everything, including billing and deleting the organization.' },
  admin: { label: 'Admin', can: 'Invite and remove people, change roles, run and manage assessments.' },
  member: { label: 'Member', can: 'Run assessments and work with reports and findings.' },
  viewer: { label: 'Viewer', can: 'Read reports and findings. Cannot run scans or change settings.' },
};

const statusColor: Record<string, string> = {
  active: 'var(--status-pass)',
  pending: 'var(--severity-medium)',
  revoked: 'var(--severity-critical)',
};

/** Access level reads as weight: owner solid, admin tinted, member outlined, viewer quiet. */
function RolePill({ role }: { role: Role }) {
  return (
    <span
      className={cn(
        'inline-flex items-center rounded-sm px-2 py-0.5 text-[0.72rem] font-semibold',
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

function Avatar({ name, muted }: { name: string; muted?: boolean }) {
  const initials = name.trim().split(/[\s@.]+/).filter(Boolean).slice(0, 2).map((part) => part[0]?.toUpperCase()).join('');
  const shades = ['var(--brand-500)', 'var(--brand-400)', 'var(--navy-700)', 'var(--brand-600)'];
  const shade = shades[[...name].reduce((sum, ch) => sum + ch.charCodeAt(0), 0) % shades.length];
  return (
    <span
      className={cn('flex size-9 shrink-0 items-center justify-center rounded-full text-[0.75rem] font-semibold text-white', muted && 'opacity-50')}
      style={{ background: shade }}
      aria-hidden="true"
    >
      {initials || '?'}
    </span>
  );
}

export default TeamPage;
