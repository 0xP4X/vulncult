import { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { useMutation } from '@tanstack/react-query';
import { api } from '../../lib/api';
import type { AccountResponse, OrganizationInvitation } from '../../lib/types';
import { formatRelative, targetHostname } from '../../lib/utils';
import { Notice } from '../../components/ui/Notice';
import { RiskBadge } from '../../components/ui/Badge';
import { Button, ButtonLink } from '../../components/ui/Button';
import { Card, CardHeader, EmptyState, PageHeader } from '../../components/account/Cards';
import { DashboardIcon, type DashboardIconName } from '../../components/account/DashboardIcon';
import { useAccount } from './AccountLayout';
import { AccountLoading } from './AccountLoading';
import { Avatar, RolePill, fieldClass, roleInfo } from './teamShared';

const message = (err: unknown, fallback: string) => (err instanceof Error ? err.message : fallback);

export function OrganizationPage() {
  const { account, refresh } = useAccount();
  if (!account || !account.user) return <AccountLoading label="Loading organization" />;
  const org = account.organization;

  return (
    <div className="space-y-5">
      <PageHeader
        title="Organization"
        description={
          org
            ? 'Your team, the plan everyone shares and who looks after it.'
            : 'Work as a team: one plan for everyone, shared reports and clear roles.'
        }
        actions={org ? <OrgSwitcher account={account} refresh={refresh} /> : null}
      />
      <Invitations invitations={account.invitations} verified={account.user.email_verified} refresh={refresh} />
      {org ? <OrganizationView account={account} refresh={refresh} /> : <CreateOrganization account={account} refresh={refresh} />}
    </div>
  );
}

type Refresh = () => Promise<unknown>;

/* ------------------------------------------------------------------ */
/* Invitations addressed to me                                          */
/* ------------------------------------------------------------------ */

function Invitations({ invitations, verified, refresh }: { invitations: OrganizationInvitation[]; verified: boolean; refresh: Refresh }) {
  const [error, setError] = useState('');
  const respond = useMutation({
    mutationFn: ({ id, decision }: { id: string; decision: 'accept' | 'decline' }) => api.post(`/api/invitations/${id}/${decision}`, {}),
    onSuccess: () => {
      setError('');
      void refresh();
    },
    onError: (err) => setError(message(err, 'Could not answer the invitation')),
  });
  if (!invitations.length) return null;
  return (
    <Card>
      <CardHeader title={invitations.length === 1 ? 'You have an invitation' : `You have ${invitations.length} invitations`} icon="EnvelopeSimple" />
      {error ? <Notice tone="error" className="mx-5 mt-4">{error}</Notice> : null}
      {!verified ? (
        <Notice tone="warning" className="mx-5 mt-4">Confirm your email address first; joining a team needs a verified email.</Notice>
      ) : null}
      <ul className="divide-y divide-line">
        {invitations.map((inv) => (
          <li key={inv.id} className="flex flex-wrap items-center gap-3 px-5 py-4">
            <Avatar name={inv.organization.name} />
            <div className="min-w-0 flex-1">
              <p className="text-[0.88rem] font-semibold text-ink">{inv.organization.name}</p>
              <p className="text-[0.76rem] text-muted">
                {inv.invitedBy ? `${inv.invitedBy} invited you as ` : 'Invited as '}
                <span className="font-medium text-muted-strong">{roleInfo[inv.role].label.toLowerCase()}</span> · expires {formatRelative(inv.expiresAt)}
              </p>
            </div>
            <div className="flex gap-2">
              <Button size="sm" disabled={respond.isPending || !verified} onClick={() => respond.mutate({ id: inv.id, decision: 'accept' })}>
                Join {inv.organization.name}
              </Button>
              <Button size="sm" variant="ghost" disabled={respond.isPending} onClick={() => respond.mutate({ id: inv.id, decision: 'decline' })}>
                Decline
              </Button>
            </div>
          </li>
        ))}
      </ul>
    </Card>
  );
}

/* ------------------------------------------------------------------ */
/* No organization yet                                                  */
/* ------------------------------------------------------------------ */

const benefits: { icon: DashboardIconName; title: string; body: string }[] = [
  { icon: 'CreditCard', title: 'One plan for everyone', body: 'Members use the organization’s subscription. No per-seat pricing.' },
  { icon: 'ClipboardText', title: 'Shared reports', body: 'Everyone on the team can open the reports their colleagues run.' },
  { icon: 'IdentificationBadge', title: 'Clear roles', body: 'Owner, admins, members and read-only viewers. Invitations need the person to accept.' },
];

function CreateOrganization({ account, refresh }: { account: AccountResponse; refresh: Refresh }) {
  const [name, setName] = useState(account.profile.company || '');
  const [billingEmail, setBillingEmail] = useState(account.user.email || '');
  const [error, setError] = useState('');
  const create = useMutation({
    mutationFn: () => api.post('/api/organizations', { name, billingEmail }),
    onSuccess: () => void refresh(),
    onError: (err) => setError(message(err, 'Could not create the organization')),
  });

  return (
    <div className="grid gap-5 lg:grid-cols-[minmax(0,1fr)_20rem]">
      <Card className="p-5 sm:p-6">
        <h2 className="text-[0.95rem] font-semibold text-ink">Create your organization</h2>
        <p className="mt-1 text-[0.8rem] text-muted">
          You’ll be its owner. Plans are billed to the organization, so upgrading it covers everyone you invite.
        </p>
        {error ? <Notice tone="error" className="mt-4">{error}</Notice> : null}
        <form
          className="mt-5 space-y-4"
          onSubmit={(event) => {
            event.preventDefault();
            setError('');
            create.mutate();
          }}
        >
          <label className="block">
            <span className="text-[0.78rem] font-medium text-ink">Organization name</span>
            <input value={name} onChange={(e) => setName(e.target.value)} placeholder="Acme Security" autoFocus maxLength={200} className={`${fieldClass} mt-1.5`} />
          </label>
          <label className="block">
            <span className="text-[0.78rem] font-medium text-ink">Billing email</span>
            <input type="email" value={billingEmail} onChange={(e) => setBillingEmail(e.target.value)} placeholder="billing@company.com" className={`${fieldClass} mt-1.5`} />
            <span className="mt-1 block text-[0.72rem] text-muted">Receipts and payment notices go here. Only owners and admins see it.</span>
          </label>
          <Button type="submit" disabled={create.isPending || name.trim().length < 2}>
            {create.isPending ? 'Creating…' : 'Create organization'}
          </Button>
        </form>
      </Card>
      <Card className="h-fit p-5">
        <p className="text-[0.85rem] font-semibold text-ink">What an organization gives you</p>
        <ul className="mt-4 space-y-4">
          {benefits.map((b) => (
            <li key={b.title} className="flex gap-3">
              <span className="flex size-8 shrink-0 items-center justify-center rounded-sm bg-brand-50 text-brand-600 dark:bg-brand-400/15 dark:text-brand-300">
                <DashboardIcon name={b.icon} className="h-4 w-4" />
              </span>
              <div>
                <p className="text-[0.8rem] font-medium text-ink">{b.title}</p>
                <p className="mt-0.5 text-[0.75rem] leading-5 text-muted">{b.body}</p>
              </div>
            </li>
          ))}
        </ul>
        <p className="mt-4 border-t border-line pt-3 text-[0.74rem] leading-5 text-muted">
          Been invited to a team instead? The invitation appears on this page once you’re signed in with the invited email.
        </p>
      </Card>
    </div>
  );
}

/* ------------------------------------------------------------------ */
/* Organization switcher                                                */
/* ------------------------------------------------------------------ */

function OrgSwitcher({ account, refresh }: { account: AccountResponse; refresh: Refresh }) {
  const swap = useMutation({
    mutationFn: (id: string) => api.post(`/api/organizations/${id}/switch`, {}),
    onSuccess: () => void refresh(),
  });
  if (account.organizations.length < 2 || !account.organization) return null;
  return (
    <label className="flex items-center gap-2 text-[0.78rem] text-muted">
      <span className="hidden sm:inline">Viewing</span>
      <select
        value={account.organization.id}
        disabled={swap.isPending}
        onChange={(e) => swap.mutate(e.target.value)}
        aria-label="Switch organization"
        className="h-9 rounded-sm border border-line bg-surface px-2.5 text-[0.82rem] font-medium text-ink outline-none focus:border-brand-400"
      >
        {account.organizations.map((o) => (
          <option key={o.id} value={o.id}>
            {o.name} ({roleInfo[o.role].label.toLowerCase()})
          </option>
        ))}
      </select>
    </label>
  );
}

/* ------------------------------------------------------------------ */
/* Organization view                                                    */
/* ------------------------------------------------------------------ */

function OrganizationView({ account, refresh }: { account: AccountResponse; refresh: Refresh }) {
  const org = account.organization!;
  const role = account.membershipRole;
  const manager = role === 'owner' || role === 'admin';
  const paid = org.plan.slug !== 'free';

  return (
    <>
      <Card className="p-5 sm:p-6">
        <div className="flex flex-wrap items-center gap-4">
          <Avatar name={org.name} size="lg" />
          <div className="min-w-0 flex-1">
            <p className="truncate text-[1.05rem] font-semibold text-ink">{org.name}</p>
            <p className="truncate text-[0.78rem] text-muted">
              Owned by {String(org.ownerId) === String(account.user.id) ? 'you' : org.ownerName} · created {formatRelative(org.createdAt)}
            </p>
          </div>
          <dl className="grid grid-cols-3 gap-6 text-[0.78rem]">
            <div>
              <dt className="text-muted">Plan</dt>
              <dd className="mt-0.5 font-semibold text-ink">{org.plan.name}</dd>
            </div>
            <div>
              <dt className="text-muted">Members</dt>
              <dd className="mt-0.5 font-semibold text-ink">{org.memberCount}</dd>
            </div>
            <div>
              <dt className="text-muted">Your role</dt>
              <dd className="mt-0.5">{role ? <RolePill role={role} /> : '—'}</dd>
            </div>
          </dl>
        </div>
        <div className="mt-5 rounded-sm border border-line bg-surface-soft/60 px-4 py-3 text-[0.8rem] leading-5 text-muted-strong">
          {paid ? (
            <>
              <span className="font-semibold text-ink">Everyone in {org.name} has {org.plan.name}.</span> Full reports, exports and API access come from the organization’s subscription, so new members get them as soon as they join.
            </>
          ) : (
            <>
              <span className="font-semibold text-ink">{org.name} is on the free plan.</span> Members can share reports; upgrading the organization unlocks full evidence and exports for everyone.
            </>
          )}
        </div>
        <div className="mt-4 flex flex-wrap gap-2">
          <ButtonLink to="/account/team" size="sm" variant="secondary">
            <DashboardIcon name="UsersThree" className="h-4 w-4" />
            {manager ? 'Manage members' : 'See members'}
          </ButtonLink>
          {role === 'owner' ? (
            <ButtonLink to={paid ? '/account/billing' : '/pricing'} size="sm" variant="secondary">
              <DashboardIcon name="CreditCard" className="h-4 w-4" />
              {paid ? 'Billing and invoices' : 'Upgrade the organization'}
            </ButtonLink>
          ) : null}
        </div>
      </Card>

      <TeamReports account={account} />
      <Profile account={account} refresh={refresh} />
      {role === 'owner' ? <OwnerZone account={account} refresh={refresh} /> : <LeaveOrganization account={account} refresh={refresh} />}
    </>
  );
}

function TeamReports({ account }: { account: AccountResponse }) {
  const reports = account.teamReports;
  return (
    <Card>
      <CardHeader title="Recent team reports" description="Assessments your colleagues ran. Open any of them; only the author can change exceptions." icon="ClipboardText" />
      {reports.length ? (
        <ul className="divide-y divide-line">
          {reports.slice(0, 8).map((r) => (
            <li key={r.id}>
              <Link to={`/runs/${r.id}`} className="flex flex-wrap items-center gap-3 px-5 py-3 transition hover:bg-surface-soft/70">
                <div className="min-w-0 flex-1">
                  <p className="truncate text-[0.84rem] font-medium text-ink">{targetHostname(r.target)}</p>
                  <p className="truncate text-[0.74rem] text-muted">
                    {r.author} · {formatRelative(r.created_at)}
                  </p>
                </div>
                {r.risk ? <RiskBadge risk={r.risk} className="whitespace-nowrap px-2 py-1 text-[0.6875rem]" /> : null}
              </Link>
            </li>
          ))}
        </ul>
      ) : (
        <EmptyState art="team" title="No team reports yet" body={account.organization!.memberCount > 1 ? 'When colleagues run assessments, they show up here.' : 'Invite colleagues and their reports show up here.'} />
      )}
    </Card>
  );
}

function Profile({ account, refresh }: { account: AccountResponse; refresh: Refresh }) {
  const org = account.organization!;
  const role = account.membershipRole;
  const manager = role === 'owner' || role === 'admin';
  const [editing, setEditing] = useState(false);
  const [name, setName] = useState(org.name);
  const [description, setDescription] = useState(org.description);
  const [billingEmail, setBillingEmail] = useState(org.billingEmail);
  const [error, setError] = useState('');
  const [saved, setSaved] = useState(false);

  useEffect(() => {
    setName(org.name);
    setDescription(org.description);
    setBillingEmail(org.billingEmail);
  }, [org.id, org.name, org.description, org.billingEmail]);

  const save = useMutation({
    mutationFn: () =>
      api.patch(`/api/organizations/${org.id}`, role === 'owner' ? { name, description, billingEmail } : { name, description }),
    onSuccess: async () => {
      setEditing(false);
      setSaved(true);
      setError('');
      await refresh();
    },
    onError: (err) => setError(message(err, 'Could not save the changes')),
  });

  return (
    <Card className="p-5 sm:p-6">
      <div className="flex items-center justify-between gap-3">
        <div>
          <h2 className="text-[0.95rem] font-semibold text-ink">Details</h2>
          {!manager ? <p className="mt-0.5 text-[0.76rem] text-muted">Only owners and admins can change these.</p> : null}
        </div>
        {manager && !editing ? (
          <Button size="sm" variant="secondary" onClick={() => { setEditing(true); setSaved(false); }}>
            Edit
          </Button>
        ) : null}
      </div>
      {error ? <Notice tone="error" className="mt-4">{error}</Notice> : null}
      {saved && !editing ? <Notice tone="success" className="mt-4">Saved.</Notice> : null}
      <form
        className="mt-4 grid gap-4 sm:grid-cols-2"
        onSubmit={(e) => {
          e.preventDefault();
          save.mutate();
        }}
      >
        <label className="block">
          <span className="text-[0.78rem] font-medium text-ink">Organization name</span>
          <input value={name} onChange={(e) => setName(e.target.value)} disabled={!editing} maxLength={200} className={`${fieldClass} mt-1.5`} />
        </label>
        {manager ? (
          <label className="block">
            <span className="text-[0.78rem] font-medium text-ink">Billing email</span>
            <input
              type="email"
              value={billingEmail}
              onChange={(e) => setBillingEmail(e.target.value)}
              disabled={!editing || role !== 'owner'}
              className={`${fieldClass} mt-1.5`}
            />
            <span className="mt-1 block text-[0.72rem] text-muted">{role === 'owner' ? 'Receipts and payment notices go here.' : 'Only the owner can change this.'}</span>
          </label>
        ) : null}
        <label className="block sm:col-span-2">
          <span className="text-[0.78rem] font-medium text-ink">Description <span className="font-normal text-muted">(optional)</span></span>
          <textarea
            value={description}
            onChange={(e) => setDescription(e.target.value)}
            disabled={!editing}
            maxLength={500}
            rows={2}
            placeholder="What this team looks after, e.g. “Security for the customer-facing apps”."
            className={`${fieldClass} mt-1.5 h-auto py-2`}
          />
        </label>
        {editing ? (
          <div className="flex gap-2 sm:col-span-2">
            <Button type="submit" size="sm" disabled={save.isPending || name.trim().length < 2}>
              {save.isPending ? 'Saving…' : 'Save changes'}
            </Button>
            <Button
              type="button"
              size="sm"
              variant="ghost"
              onClick={() => {
                setEditing(false);
                setError('');
                setName(org.name);
                setDescription(org.description);
                setBillingEmail(org.billingEmail);
              }}
            >
              Cancel
            </Button>
          </div>
        ) : null}
      </form>
    </Card>
  );
}

function LeaveOrganization({ account, refresh }: { account: AccountResponse; refresh: Refresh }) {
  const org = account.organization!;
  const [error, setError] = useState('');
  const leave = useMutation({
    mutationFn: () => api.post(`/api/organizations/${org.id}/leave`, {}),
    onSuccess: () => void refresh(),
    onError: (err) => setError(message(err, 'Could not leave the organization')),
  });
  return (
    <Card className="p-5 sm:p-6">
      <h2 className="text-[0.95rem] font-semibold text-ink">Leave {org.name}</h2>
      <p className="mt-1 max-w-xl text-[0.8rem] leading-5 text-muted">
        You lose access to the team’s reports and, if the organization pays for a plan, to its features. Your own reports stay with you.
      </p>
      {error ? <Notice tone="error" className="mt-3">{error}</Notice> : null}
      <Button
        size="sm"
        variant="secondary"
        className="mt-4"
        disabled={leave.isPending}
        onClick={() => {
          if (window.confirm(`Leave ${org.name}? You'll need a new invitation to come back.`)) leave.mutate();
        }}
      >
        <DashboardIcon name="SignOut" className="h-4 w-4" />
        {leave.isPending ? 'Leaving…' : 'Leave organization'}
      </Button>
    </Card>
  );
}

function OwnerZone({ account, refresh }: { account: AccountResponse; refresh: Refresh }) {
  const org = account.organization!;
  const others = account.memberships.filter((m) => m.userId !== String(account.user.id) && m.status === 'active');
  const [target, setTarget] = useState('');
  const [typed, setTyped] = useState('');
  const [deleting, setDeleting] = useState(false);
  const [error, setError] = useState('');

  const transfer = useMutation({
    mutationFn: () => api.post(`/api/organizations/${org.id}/transfer`, { memberId: target }),
    onSuccess: () => {
      setTarget('');
      setError('');
      void refresh();
    },
    onError: (err) => setError(message(err, 'Could not transfer ownership')),
  });
  const remove = useMutation({
    mutationFn: () => api.delete(`/api/organizations/${org.id}`),
    onSuccess: () => void refresh(),
    onError: (err) => setError(message(err, 'Could not delete the organization')),
  });

  const chosen = others.find((m) => m.id === target);

  return (
    <section className="rounded-md border p-5 sm:p-6" style={{ borderColor: 'color-mix(in srgb, var(--severity-critical) 30%, var(--line))' }}>
      <h2 className="text-[0.95rem] font-semibold text-ink">Ownership</h2>
      {error ? <Notice tone="error" className="mt-3">{error}</Notice> : null}

      <div className="mt-4 grid gap-6 lg:grid-cols-2">
        <div>
          <p className="text-[0.84rem] font-medium text-ink">Transfer ownership</p>
          <p className="mt-1 text-[0.78rem] leading-5 text-muted">The new owner controls billing and can delete the organization. You become an admin.</p>
          {others.length ? (
            <div className="mt-3 flex flex-wrap gap-2">
              <select
                value={target}
                onChange={(e) => setTarget(e.target.value)}
                aria-label="New owner"
                className="h-9 min-w-0 flex-1 rounded-sm border border-line bg-surface px-2.5 text-[0.82rem] text-ink outline-none focus:border-brand-400"
              >
                <option value="">Choose a member…</option>
                {others.map((m) => (
                  <option key={m.id} value={m.id}>
                    {m.user.name} ({m.user.email})
                  </option>
                ))}
              </select>
              <Button
                size="sm"
                variant="secondary"
                disabled={!chosen || transfer.isPending}
                onClick={() => {
                  if (chosen && window.confirm(`Make ${chosen.user.name} the owner of ${org.name}? You'll become an admin.`)) transfer.mutate();
                }}
              >
                <DashboardIcon name="Crown" className="h-4 w-4" />
                Make owner
              </Button>
            </div>
          ) : (
            <p className="mt-3 text-[0.78rem] text-muted">Invite someone first; ownership can only go to a member.</p>
          )}
        </div>

        <div>
          <p className="text-[0.84rem] font-medium text-ink">Delete organization</p>
          <p className="mt-1 text-[0.78rem] leading-5 text-muted">
            Removes the team and every member’s access to shared reports. Each person keeps their own reports. Not possible while a subscription is active.
          </p>
          {deleting ? (
            <div className="mt-3 space-y-2">
              <label className="block text-[0.78rem] text-muted-strong">
                Type <span className="font-semibold text-ink">{org.name}</span> to confirm
                <input value={typed} onChange={(e) => setTyped(e.target.value)} autoFocus className={`${fieldClass} mt-1.5 h-9`} />
              </label>
              <div className="flex gap-2">
                <Button variant="destructive" size="sm" disabled={remove.isPending || typed !== org.name} onClick={() => remove.mutate()}>
                  {remove.isPending ? 'Deleting…' : 'Delete permanently'}
                </Button>
                <Button variant="ghost" size="sm" onClick={() => { setDeleting(false); setTyped(''); }}>
                  Cancel
                </Button>
              </div>
            </div>
          ) : (
            <Button variant="secondary" size="sm" className="mt-3" onClick={() => setDeleting(true)}>
              <DashboardIcon name="Trash" className="h-4 w-4" />
              Delete organization…
            </Button>
          )}
        </div>
      </div>
    </section>
  );
}

export default OrganizationPage;
