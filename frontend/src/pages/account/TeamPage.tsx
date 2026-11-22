import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Link } from 'react-router-dom';
import {
  CheckCircle,
  EnvelopeSimple,
  Plus,
  ShieldCheck,
  Trash,
  User,
  Users,
  WarningCircle,
  X,
} from '@phosphor-icons/react';
import { api } from '../../lib/api';
import type { OrganizationMember } from '../../lib/types';
import { cn, getPlanName } from '../../lib/utils';
import { Button, ButtonLink } from '../../components/ui/Button';
import { Container } from '../../components/ui/Container';
import { SectionHeading } from '../../components/ui/SectionHeading';
import { Breadcrumb } from '../../components/ui/Breadcrumb';
import { useAccount } from './AccountLayout';

type Mode = 'invite' | 'edit';

interface TeamPageProps {
  organization?: { id: string; name: string; slug: string; ownerId: string };
  memberships?: OrganizationMember[];
  currentUserId?: string;
  currentUserRole?: string;
}

export function TeamPage({ organization, memberships, currentUserId, currentUserRole }: TeamPageProps) {
  const { account } = useAccount();
  const [mode, setMode] = useState<Mode>('invite');
  const [email, setEmail] = useState('');
  const [role, setRole] = useState<'owner' | 'admin' | 'member' | 'viewer'>('member');
  const [editingId, setEditingId] = useState<string | null>(null);
  const [editingRole, setEditingRole] = useState<'owner' | 'admin' | 'member' | 'viewer'>('member');
  const [error, setError] = useState('');

  // Guard: account data might not be ready yet
  if (!account || !account.user) {
    return (
      <section className="py-6 sm:py-8">
        <Container>
          <div className="flex h-64 items-center justify-center rounded border border-line bg-surface">
            <span className="h-5 w-5 animate-spin rounded-full border-2 border-brand-500 border-t-transparent" />
          </div>
        </Container>
      </section>
    );
  }

  // Use context data if props not provided
  const org = organization || account.organization;
  const members = memberships || account.memberships || [];
  const currentUser = currentUserId || account.user.id;
  const userRole = currentUserRole || account.membershipRole || 'member';

  const queryClient = useQueryClient();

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

  const canManage = userRole === 'owner' || userRole === 'admin';

  if (!org) {
    return (
      <section className="py-6 sm:py-8">
        <Container>
          <SectionHeading
            eyebrow="Team & Organization"
            title="Team members"
            description="Manage who has access to your organization and their permissions."
          />
          <div className="mt-8">
            <div className="rounded-lg border border-line bg-surface p-6 text-center">
              <p className="text-muted mb-6">You don't have an organization yet. Create one to start managing team members.</p>
              <ButtonLink to="/account/organization" variant="primary">
                <Plus className="h-3.5 w-3.5" weight="bold" />
                Create organization
              </ButtonLink>
            </div>
          </div>
        </Container>
      </section>
    );
  }

  return (
    <section className="py-6 sm:py-8">
      <Container>
        <Breadcrumb
          items={[
            { label: 'Settings', href: '/account/team' },
            { label: 'Team members', current: true },
          ]}
        />
        <SectionHeading
          eyebrow="Team & Organization"
          title="Team members"
          description="Manage who has access to your organization and their permissions."
        />

        <div className="mt-8">
          <div className="rounded-lg border border-line bg-surface p-6">
            <div className="flex items-center justify-between mb-6">
              <h3 className="font-semibold text-ink">Team members</h3>
              {canManage && <Button onClick={() => setMode('invite')}>Invite member</Button>}
            </div>

            {error && (
              <div className="mb-4 rounded border border-red-200 bg-red-50/60 px-4 py-3 text-red-700 dark:border-red-500/25 dark:bg-red-500/[0.07] dark:text-red-300">
                {error}
              </div>
            )}

            {mode === 'invite' && canManage && (
              <div className="mb-6 p-4 rounded-lg border border-line bg-surface-soft">
                <h4 className="font-medium text-ink mb-3">Invite new member</h4>
                <div className="grid gap-3 sm:grid-cols-[1fr_1fr_auto]">
                  <input
                    type="email"
                    value={email}
                    onChange={(e) => setEmail(e.target.value)}
                    placeholder="member@example.com"
                    className="h-10 rounded border border-line bg-surface px-3 text-[0.875rem] text-ink outline-none transition focus:border-brand-400"
                  />
                  <select
                    value={role}
                    onChange={(e) => setRole(e.target.value as 'owner' | 'admin' | 'member' | 'viewer')}
                    className="h-10 rounded border border-line bg-surface px-3 text-[0.875rem] text-ink outline-none transition focus:border-brand-400"
                  >
                    <option value="member">Member</option>
                    <option value="admin">Admin</option>
                    <option value="viewer">Viewer</option>
                    <option value="owner">Owner</option>
                  </select>
                  <div className="flex gap-2">
                    <Button variant="secondary" onClick={() => setMode('invite')}>
                      <X className="h-4 w-4" />
                      Cancel
                    </Button>
                    <Button onClick={() => inviteMutation.mutate({ email, role })} disabled={inviteMutation.isPending || !email}>
                      {inviteMutation.isPending ? 'Inviting…' : 'Send invite'}
                    </Button>
                  </div>
                </div>
              </div>
            )}

            <div className="overflow-x-auto">
              <table className="w-full text-left">
                <thead>
                  <tr className="border-b border-line">
                    <th className="pb-3 pr-4 text-left text-[0.75rem] font-semibold tracking-[0.04em] text-muted">Member</th>
                    <th className="pb-3 pr-4 text-left text-[0.75rem] font-semibold tracking-[0.04em] text-muted">Role</th>
                    <th className="pb-3 pr-4 text-left text-[0.75rem] font-semibold tracking-[0.04em] text-muted">Status</th>
                    <th className="pb-3 text-right text-[0.75rem] font-semibold tracking-[0.04em] text-muted"></th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-line/50">
                  {members.map((member) => (
                    <tr key={member.id} className="hover:bg-surface-soft/50">
                      <td className="py-4 pr-4">
                        <div className="flex items-center gap-3">
                          <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-full bg-brand-50 text-brand-600 text-[0.75rem] font-semibold dark:bg-white/5 dark:text-brand-300">
                            {member.user.email.charAt(0).toUpperCase()}
                          </div>
                          <div>
                            <p className="font-medium text-ink truncate">{member.user.name || member.user.email}</p>
                            <p className="text-sm text-muted truncate max-w-[200px]">{member.user.email}</p>
                            {member.userId === currentUser && <span className="text-[0.7rem] text-muted ml-1">(you)</span>}
                          </div>
                        </div>
                      </td>
                      <td className="py-4 pr-4">
                        {editingId === member.id && canManage ? (
                          <select
                            value={editingRole}
                            onChange={(e) => setEditingRole(e.target.value as 'owner' | 'admin' | 'member' | 'viewer')}
                            className="h-8 w-36 rounded border border-line bg-surface px-2.5 py-1.5 text-sm font-medium text-ink outline-none focus:border-brand-400"
                          >
                            <option value="owner">Owner</option>
                            <option value="admin">Admin</option>
                            <option value="member">Member</option>
                            <option value="viewer">Viewer</option>
                          </select>
                        ) : (
                          <span className={cn(
                            'inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-[0.75rem] font-medium',
                            member.role === 'owner' && 'bg-amber-50 text-amber-700 dark:bg-amber-500/15 dark:text-amber-300',
                            member.role === 'admin' && 'bg-blue-50 text-blue-700 dark:bg-blue-500/15 dark:text-blue-300',
                            member.role === 'member' && 'bg-green-50 text-green-700 dark:bg-green-500/15 dark:text-green-300',
                            member.role === 'viewer' && 'bg-muted text-muted dark:bg-white/5 dark:text-muted'
                          )}>
                            {member.role.charAt(0).toUpperCase() + member.role.slice(1)}
                          </span>
                        )}
                      </td>
                      <td className="py-4 pr-4">
                        <span className={cn(
                          'inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[0.6875rem] font-medium',
                          member.status === 'active' && 'bg-green-50 text-green-700 dark:bg-green-500/15 dark:text-green-300',
                          member.status === 'pending' && 'bg-amber-50 text-amber-700 dark:bg-amber-500/15 dark:text-amber-300',
                          member.status === 'revoked' && 'bg-red-50 text-red-700 dark:bg-red-500/15 dark:text-red-300',
                        )}>
                          <span className="h-1.5 w-1.5 rounded-full bg-current opacity-80" />
                          {member.status.charAt(0).toUpperCase() + member.status.slice(1)}
                        </span>
                      </td>
                      <td className="py-4 text-right">
                        <div className="flex items-center justify-end gap-1.5">
                          {canManage && member.userId !== currentUser && (
                            <>
                              {editingId === member.id ? (
                                <>
                                  <Button
                                    variant="secondary"
                                    size="sm"
                                    onClick={() => updateMutation.mutate({ id: member.id, role: editingRole })}
                                    disabled={updateMutation.isPending}
                                  >
                                    <CheckCircle className="h-3.5 w-3.5" />
                                    Save
                                  </Button>
                                  <Button
                                    variant="ghost"
                                    size="sm"
                                    onClick={() => setEditingId(null)}
                                    disabled={updateMutation.isPending}
                                  >
                                    <X className="h-3.5 w-3.5" />
                                    Cancel
                                  </Button>
                                </>
                              ) : (
                                <Button
                                  variant="ghost"
                                  size="sm"
                                  onClick={() => { setEditingId(member.id); setEditingRole(member.role); }}
                                  disabled={updateMutation.isPending}
                                >
                                  <X className="h-3.5 w-3.5" />
                                </Button>
                              )}
                              <Button
                                variant="ghost"
                                size="sm"
                                onClick={() => removeMutation.mutate(member.id)}
                                disabled={removeMutation.isPending}
                              >
                                <Trash className="h-3.5 w-3.5" weight="fill" />
                              </Button>
                            </>
                          )}
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            {members.length === 0 && (
              <div className="text-center py-8 text-muted">
                No team members yet. Invite your first member to get started.
              </div>
            )}
          </div>
        </div>
      </Container>
    </section>
  );
}

export default TeamPage;