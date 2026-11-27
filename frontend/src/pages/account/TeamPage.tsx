import { useState } from 'react';
import { useMutation, useQueryClient } from '@tanstack/react-query';
import { api } from '../../lib/api';
import type { OrganizationMember } from '../../lib/types';
import { cn } from '../../lib/utils';
import { Button, ButtonLink } from '../../components/ui/Button';
import { PageHeader } from '../../components/account/Cards';
import { Breadcrumb } from '../../components/ui/Breadcrumb';
import { useAccount } from './AccountLayout';
import { AccountLoading } from './AccountLoading';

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
      <>
          <PageHeader title="Team members" description="Manage who has access to your organization and their permissions." />
          <div className="mt-6 rounded-sm border border-line bg-surface p-6 text-center">
            <p className="mb-5 text-[0.82rem] text-muted">
              You don't have an organization yet. Create one to start managing team members.
            </p>
            <ButtonLink to="/account/organization" variant="primary">
              Create organization
            </ButtonLink>
          </div>
      </>
    );
  }

  return (
    <>
        <Breadcrumb
          items={[
            { label: 'Settings', href: '/account/team' },
            { label: 'Team members', current: true },
          ]}
        />
        <PageHeader title="Team members" description="Manage who has access to your organization and their permissions." />

        <div className="mt-6 rounded-sm border border-line bg-surface p-6">
          <div className="mb-6 flex items-center justify-between">
            <h2 className="text-[0.9rem] font-semibold text-ink">Members</h2>
            {canManage ? <Button onClick={() => setMode('invite')}>Invite member</Button> : null}
          </div>

          {error ? (
            <div className="mb-4 rounded-sm border border-red-200 bg-red-50/60 px-4 py-3 text-[0.82rem] text-red-700 dark:border-red-500/25 dark:bg-red-500/[0.07] dark:text-red-300">
              {error}
            </div>
          ) : null}

          {mode === 'invite' && canManage ? (
            <div className="mb-6 rounded-sm border border-line bg-surface-soft p-4">
              <h3 className="mb-3 text-[0.84rem] font-medium text-ink">Invite new member</h3>
              <div className="grid gap-3 sm:grid-cols-[1fr_1fr_auto]">
                <input
                  type="email"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  placeholder="member@example.com"
                  className="h-9 rounded-sm border border-line bg-surface px-3 text-[0.82rem] text-ink outline-none transition focus:border-brand-400"
                />
                <select
                  value={role}
                  onChange={(e) => setRole(e.target.value as 'owner' | 'admin' | 'member' | 'viewer')}
                  className="h-9 rounded-sm border border-line bg-surface px-3 text-[0.82rem] text-ink outline-none transition focus:border-brand-400"
                >
                  <option value="member">Member</option>
                  <option value="admin">Admin</option>
                  <option value="viewer">Viewer</option>
                  <option value="owner">Owner</option>
                </select>
                <div className="flex gap-2">
                  <Button variant="secondary" onClick={() => setMode('edit')}>
                    Cancel
                  </Button>
                  <Button
                    onClick={() => inviteMutation.mutate({ email, role })}
                    disabled={inviteMutation.isPending || !email}
                  >
                    {inviteMutation.isPending ? 'Inviting…' : 'Send invite'}
                  </Button>
                </div>
              </div>
            </div>
          ) : null}

          <div className="overflow-x-auto">
            <table className="w-full text-left">
              <thead>
                <tr className="border-b border-line">
                  <th className="pb-3 pr-4 text-left text-[0.72rem] font-semibold text-muted">Member</th>
                  <th className="pb-3 pr-4 text-left text-[0.72rem] font-semibold text-muted">Role</th>
                  <th className="pb-3 pr-4 text-left text-[0.72rem] font-semibold text-muted">Status</th>
                  <th className="pb-3 text-right text-[0.72rem] font-semibold text-muted"></th>
                </tr>
              </thead>
              <tbody className="divide-y divide-line/50">
                {members.map((member) => (
                  <tr key={member.id} className="hover:bg-surface-soft/50">
                    <td className="py-4 pr-4">
                      <div>
                        <p className="truncate font-medium text-ink">
                          {member.user.name || member.user.email}
                          {member.userId === currentUser ? (
                            <span className="ml-1 text-[0.7rem] text-muted">(you)</span>
                          ) : null}
                        </p>
                        <p className="max-w-[220px] truncate text-[0.78rem] text-muted">{member.user.email}</p>
                      </div>
                    </td>
                    <td className="py-4 pr-4">
                      {editingId === member.id && canManage ? (
                        <select
                          value={editingRole}
                          onChange={(e) => setEditingRole(e.target.value as 'owner' | 'admin' | 'member' | 'viewer')}
                          className="h-8 w-36 rounded-sm border border-line bg-surface px-2.5 py-1.5 text-sm font-medium text-ink outline-none focus:border-brand-400"
                        >
                          <option value="owner">Owner</option>
                          <option value="admin">Admin</option>
                          <option value="member">Member</option>
                          <option value="viewer">Viewer</option>
                        </select>
                      ) : (
                        <span
                          className={cn(
                            'inline-flex items-center rounded-sm px-2 py-0.5 text-[0.75rem] font-medium',
                            member.role === 'owner' && 'bg-amber-50 text-amber-700 dark:bg-amber-500/15 dark:text-amber-300',
                            member.role === 'admin' && 'bg-blue-50 text-blue-700 dark:bg-blue-500/15 dark:text-blue-300',
                            member.role === 'member' && 'bg-green-50 text-green-700 dark:bg-green-500/15 dark:text-green-300',
                            member.role === 'viewer' && 'bg-muted text-muted dark:bg-white/5 dark:text-muted',
                          )}
                        >
                          {member.role.charAt(0).toUpperCase() + member.role.slice(1)}
                        </span>
                      )}
                    </td>
                    <td className="py-4 pr-4">
                      <span
                        className={cn(
                          'inline-flex items-center rounded-sm px-2 py-0.5 text-[0.6875rem] font-medium',
                          member.status === 'active' && 'bg-green-50 text-green-700 dark:bg-green-500/15 dark:text-green-300',
                          member.status === 'pending' && 'bg-amber-50 text-amber-700 dark:bg-amber-500/15 dark:text-amber-300',
                          member.status === 'revoked' && 'bg-red-50 text-red-700 dark:bg-red-500/15 dark:text-red-300',
                        )}
                      >
                        {member.status.charAt(0).toUpperCase() + member.status.slice(1)}
                      </span>
                    </td>
                    <td className="py-4 text-right">
                      <div className="flex items-center justify-end gap-1.5">
                        {canManage && member.userId !== currentUser ? (
                          <>
                            {editingId === member.id ? (
                              <>
                                <Button
                                  variant="secondary"
                                  size="sm"
                                  onClick={() => updateMutation.mutate({ id: member.id, role: editingRole })}
                                  disabled={updateMutation.isPending}
                                >
                                  Save
                                </Button>
                                <Button
                                  variant="ghost"
                                  size="sm"
                                  onClick={() => setEditingId(null)}
                                  disabled={updateMutation.isPending}
                                >
                                  Cancel
                                </Button>
                              </>
                            ) : (
                              <Button
                                variant="ghost"
                                size="sm"
                                onClick={() => {
                                  setEditingId(member.id);
                                  setEditingRole(member.role);
                                }}
                                disabled={updateMutation.isPending}
                              >
                                Edit
                              </Button>
                            )}
                            <Button
                              variant="ghost"
                              size="sm"
                              onClick={() => removeMutation.mutate(member.id)}
                              disabled={removeMutation.isPending}
                            >
                              Remove
                            </Button>
                          </>
                        ) : null}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          {members.length === 0 ? (
            <div className="py-8 text-center text-[0.82rem] text-muted">
              No team members yet. Invite your first member to get started.
            </div>
          ) : null}
        </div>
    </>
  );
}

export default TeamPage;
