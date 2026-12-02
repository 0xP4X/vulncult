import { useState } from 'react';
import { useMutation } from '@tanstack/react-query';
import { api } from '../../lib/api';
import type { OrganizationRole } from '../../lib/types';
import { formatRelative } from '../../lib/utils';
import { Button, ButtonLink } from '../../components/ui/Button';
import { Card, CardHeader, EmptyState, PageHeader } from '../../components/account/Cards';
import { useAccount } from './AccountLayout';
import { AccountLoading } from './AccountLoading';
import { Notice } from '../../components/ui/Notice';
import { DashboardIcon } from '../../components/account/DashboardIcon';
import { Avatar, ROLES, RolePill, canActOn, fieldClass, grantableRoles, roleInfo } from './teamShared';

const message = (err: unknown, fallback: string) => (err instanceof Error ? err.message : fallback);

export function TeamPage() {
  const { account, refresh } = useAccount();
  const [inviting, setInviting] = useState(false);
  const [email, setEmail] = useState('');
  const [role, setRole] = useState<OrganizationRole>('member');
  const [editingId, setEditingId] = useState<string | null>(null);
  const [editingRole, setEditingRole] = useState<OrganizationRole>('member');
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');

  const org = account?.organization;
  const myRole = account?.membershipRole ?? null;
  const grantable = grantableRoles(myRole);
  const canManage = grantable.length > 0;

  const done = (text: string) => {
    setError('');
    setNotice(text);
    return refresh();
  };
  const fail = (fallback: string) => (err: unknown) => {
    setNotice('');
    setError(message(err, fallback));
  };

  const invite = useMutation({
    mutationFn: () => api.post<{ resent: boolean }>(`/api/organizations/${org?.id}/members`, { email: email.trim(), role }),
    onSuccess: (res) => {
      const sentTo = email.trim();
      setEmail('');
      setRole('member');
      setInviting(false);
      void done(res?.resent ? `Invitation sent again to ${sentTo}.` : `Invitation sent to ${sentTo}. They join once they accept.`);
    },
    onError: fail('Could not send the invitation'),
  });

  const changeRole = useMutation({
    mutationFn: (data: { id: string; role: OrganizationRole }) => api.patch(`/api/organizations/${org?.id}/members/${data.id}`, { role: data.role }),
    onSuccess: () => {
      setEditingId(null);
      void done('Role updated.');
    },
    onError: fail('Could not change the role'),
  });

  const removeMember = useMutation({
    mutationFn: (id: string) => api.delete(`/api/organizations/${org?.id}/members/${id}`),
    onSuccess: () => void done('Member removed.'),
    onError: fail('Could not remove the member'),
  });

  const invitationAction = useMutation({
    mutationFn: ({ id, action }: { id: string; action: 'resend' | 'revoke' }) =>
      action === 'resend'
        ? api.post(`/api/organizations/${org?.id}/invitations/${id}`, {})
        : api.delete(`/api/organizations/${org?.id}/invitations/${id}`),
    onSuccess: (_res, vars) => void done(vars.action === 'resend' ? 'Invitation sent again.' : 'Invitation cancelled.'),
    onError: fail('Could not update the invitation'),
  });

  if (!account || !account.user) {
    return <AccountLoading label="Loading team" />;
  }

  if (!org) {
    return (
      <div className="space-y-5">
        <PageHeader title="Team members" description="Invite colleagues and decide what each of them can do." />
        <Card>
          <EmptyState art="team" title="Create or join an organization first" body="Teams live inside an organization. Create one, or accept an invitation someone sent you.">
            <ButtonLink to="/account/organization" size="sm">
              {account.invitations.length ? 'See your invitations' : 'Create organization'}
            </ButtonLink>
          </EmptyState>
        </Card>
      </div>
    );
  }

  const members = account.memberships;
  const pending = account.pendingInvitations;

  return (
    <div className="space-y-5">
      <PageHeader
        title="Team members"
        description={`${org.name}: ${members.length} member${members.length === 1 ? '' : 's'}${pending.length ? `, ${pending.length} invited` : ''}.`}
        actions={
          canManage && !inviting ? (
            <Button size="sm" onClick={() => { setInviting(true); setNotice(''); }}>
              <DashboardIcon name="UserPlus" className="h-4 w-4" />
              Invite people
            </Button>
          ) : null
        }
      />

      {error ? <Notice tone="error">{error}</Notice> : null}
      {notice ? <Notice tone="success">{notice}</Notice> : null}

      <div className="grid gap-5 xl:grid-cols-[minmax(0,1fr)_18rem]">
        <div className="min-w-0 space-y-5">
          <Card>
            {inviting && canManage ? (
              <form
                className="space-y-3 border-b border-line bg-surface-soft/50 p-4 sm:p-5"
                onSubmit={(event) => {
                  event.preventDefault();
                  if (email.trim()) invite.mutate();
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
                      className={`${fieldClass} mt-1`}
                    />
                  </label>
                  <label className="block">
                    <span className="text-[0.78rem] font-medium text-ink">Role</span>
                    <select value={role} onChange={(e) => setRole(e.target.value as OrganizationRole)} className={`${fieldClass} mt-1 px-2.5`}>
                      {grantable.map((value) => (
                        <option key={value} value={value}>
                          {roleInfo[value].label}
                        </option>
                      ))}
                    </select>
                  </label>
                </div>
                <p className="text-[0.76rem] leading-5 text-muted">
                  <span className="font-medium text-muted-strong">{roleInfo[role].label}:</span> {roleInfo[role].can} We email them a link; they join after signing in with that address and accepting.
                </p>
                <div className="flex gap-2">
                  <Button type="submit" size="sm" disabled={invite.isPending || !email.trim()}>
                    {invite.isPending ? 'Sending…' : 'Send invitation'}
                  </Button>
                  <Button type="button" variant="ghost" size="sm" onClick={() => setInviting(false)}>
                    Cancel
                  </Button>
                </div>
              </form>
            ) : null}

            <CardHeader title="Members" icon="UsersThree" />
            <ul className="divide-y divide-line">
              {members.map((member) => {
                const you = member.userId === String(account.user.id);
                const manageable = !you && canActOn(myRole, member.role);
                const editing = editingId === member.id && manageable;
                return (
                  <li key={member.id} className="flex flex-wrap items-center gap-3 px-5 py-3.5">
                    <Avatar name={member.user.name || member.user.email} />
                    <div className="min-w-0 flex-1">
                      <p className="truncate text-[0.85rem] font-medium text-ink">
                        {member.user.name || member.user.email}
                        {you ? <span className="ml-1.5 text-[0.72rem] font-normal text-muted">you</span> : null}
                      </p>
                      <p className="truncate text-[0.75rem] text-muted">
                        {member.user.email}
                        {member.joinedAt ? <> · joined {formatRelative(member.joinedAt)}</> : null}
                      </p>
                    </div>
                    {editing ? (
                      <select
                        value={editingRole}
                        onChange={(e) => setEditingRole(e.target.value as OrganizationRole)}
                        aria-label={`Role for ${member.user.email}`}
                        className="h-8 rounded-sm border border-line bg-surface px-2 text-[0.8rem] text-ink outline-none focus:border-brand-400"
                      >
                        {grantable.map((value) => (
                          <option key={value} value={value}>
                            {roleInfo[value].label}
                          </option>
                        ))}
                      </select>
                    ) : (
                      <RolePill role={member.role} />
                    )}
                    {manageable ? (
                      <div className="flex items-center gap-1">
                        {editing ? (
                          <>
                            <Button size="sm" variant="secondary" disabled={changeRole.isPending || editingRole === member.role} onClick={() => changeRole.mutate({ id: member.id, role: editingRole })}>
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
                                setEditingRole(member.role);
                              }}
                            >
                              Change role
                            </Button>
                            <button
                              type="button"
                              aria-label={`Remove ${member.user.email}`}
                              title="Remove from organization"
                              disabled={removeMember.isPending}
                              onClick={() => {
                                if (window.confirm(`Remove ${member.user.email} from ${org.name}? They lose access to the team's reports and plan immediately.`)) {
                                  removeMember.mutate(member.id);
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
            {members.length === 1 && canManage && !inviting ? (
              <div className="border-t border-line px-5 py-4 text-[0.8rem] text-muted">
                Just you so far.{' '}
                <button type="button" className="font-medium text-brand-600 hover:underline dark:text-brand-400" onClick={() => setInviting(true)}>
                  Invite a colleague
                </button>
              </div>
            ) : null}
          </Card>

          {canManage && pending.length ? (
            <Card>
              <CardHeader title="Waiting to accept" description="Invitations expire after 14 days. Resending restarts the clock." icon="EnvelopeSimple" />
              <ul className="divide-y divide-line">
                {pending.map((inv) => {
                  const mine = grantable.includes(inv.role);
                  return (
                    <li key={inv.id} className="flex flex-wrap items-center gap-3 px-5 py-3.5">
                      <Avatar name={inv.email} muted />
                      <div className="min-w-0 flex-1">
                        <p className="truncate text-[0.85rem] font-medium text-ink">{inv.email}</p>
                        <p className="truncate text-[0.75rem] text-muted">
                          Sent {formatRelative(inv.sentAt)}
                          {inv.invitedBy ? ` by ${inv.invitedBy}` : ''} · expires {formatRelative(inv.expiresAt)}
                        </p>
                      </div>
                      <RolePill role={inv.role} />
                      {mine ? (
                        <div className="flex items-center gap-1">
                          <Button size="sm" variant="ghost" disabled={invitationAction.isPending} onClick={() => invitationAction.mutate({ id: inv.id, action: 'resend' })}>
                            Resend
                          </Button>
                          <Button size="sm" variant="ghost" disabled={invitationAction.isPending} onClick={() => invitationAction.mutate({ id: inv.id, action: 'revoke' })}>
                            Cancel invite
                          </Button>
                        </div>
                      ) : null}
                    </li>
                  );
                })}
              </ul>
            </Card>
          ) : null}
        </div>

        <Card className="h-fit p-5">
          <p className="text-[0.85rem] font-semibold text-ink">What each role can do</p>
          <ul className="mt-3 space-y-3">
            {ROLES.map((value) => (
              <li key={value}>
                <RolePill role={value} />
                <p className="mt-1 text-[0.75rem] leading-5 text-muted">{roleInfo[value].can}</p>
              </li>
            ))}
          </ul>
          <p className="mt-4 border-t border-line pt-3 text-[0.74rem] leading-5 text-muted">
            Everyone shares the organization’s plan ({org.plan.name}) and can open each other’s reports.
          </p>
        </Card>
      </div>
    </div>
  );
}

export default TeamPage;
