import { getPlanName } from '../../lib/utils';
import { Notice } from '../../components/ui/Notice';
import { useState } from 'react';
import { useMutation, useQueryClient } from '@tanstack/react-query';
import { api } from '../../lib/api';
import type { Organization } from '../../lib/types';
import { Button, ButtonLink } from '../../components/ui/Button';
import { Card, EmptyState, PageHeader } from '../../components/account/Cards';
import { useAccount } from './AccountLayout';
import { AccountLoading } from './AccountLoading';

interface OrganizationPageProps {
  organization?: Organization;
  currentUserId?: string;
}

const fieldClass =
  'h-9 w-full rounded-sm border border-line bg-surface px-3 text-[0.82rem] text-ink outline-none transition focus:border-brand-400';

export function OrganizationPage({ organization, currentUserId }: OrganizationPageProps) {
  const { account } = useAccount();
  const org = organization || account?.organization;
  const userId = currentUserId || account?.user.id;

  const [mode, setMode] = useState<'view' | 'edit'>('view');
  const [name, setName] = useState(org?.name || '');
  const [slug, setSlug] = useState(org?.slug || '');
  const [billingEmail, setBillingEmail] = useState(org?.billingEmail || '');
  const [error, setError] = useState('');
  const [createError, setCreateError] = useState('');
  const [createName, setCreateName] = useState('');
  const [createSlug, setCreateSlug] = useState('');
  const [createBillingEmail, setCreateBillingEmail] = useState('');

  const queryClient = useQueryClient();
  const orgMembers = account?.memberships ?? org?.members ?? [];
  const isOwner =
    Boolean(org && userId && String(org.ownerId) === String(userId)) ||
    account?.membershipRole === 'owner' ||
    orgMembers.some((m) => m.userId === userId && m.role === 'owner');

  const createOrgMutation = useMutation({
    mutationFn: (data: { name: string; slug: string; billingEmail?: string }) =>
      api.post('/api/organizations/create', data),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['account'] });
    },
    onError: (err) => setCreateError(err instanceof Error ? err.message : 'Failed to create organization'),
  });

  const updateMutation = useMutation({
    mutationFn: (data: { name: string; billingEmail: string; slug: string }) =>
      api.patch(`/api/organizations/${org?.id}`, {
        name: data.name,
        billingEmail: data.billingEmail,
        slug: data.slug,
      }),
    onSuccess: () => {
      setMode('view');
    },
    onError: (err) => setError(err instanceof Error ? err.message : 'Failed to update organization'),
  });

  const deleteMutation = useMutation({
    mutationFn: () => api.delete(`/api/organizations/${org?.id}`),
    onSuccess: () => {
      window.location.href = '/account';
    },
    onError: (err) => setError(err instanceof Error ? err.message : 'Failed to delete organization'),
  });

  if (!account || !account.user) {
    return <AccountLoading label="Loading organization" />;
  }

  const host = typeof window !== 'undefined' ? window.location.host : 'vulncult.com';
  const slugify = (value: string) => value.toLowerCase().trim().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 48);

  if (!org) {
    return (
      <div className="space-y-5">
        <PageHeader title="Organization" description="One place for your team, billing and shared reports." />
        <div className="grid gap-5 lg:grid-cols-[minmax(0,1fr)_18rem]">
          <Card className="p-5 sm:p-6">
            <h2 className="text-[0.95rem] font-semibold text-ink">Create your organization</h2>
            <p className="mt-1 text-[0.8rem] text-muted">You can change the name and billing email later.</p>
            {createError ? <Notice tone="error" className="mt-4">{createError}</Notice> : null}
            <form
              className="mt-5 space-y-4"
              onSubmit={(event) => {
                event.preventDefault();
                createOrgMutation.mutate({ name: createName, slug: createSlug, billingEmail: createBillingEmail });
              }}
            >
              <div>
                <label htmlFor="create-org-name" className="block text-[0.78rem] font-medium text-ink">
                  Organization name
                </label>
                <input
                  id="create-org-name"
                  value={createName}
                  onChange={(e) => {
                    const value = e.target.value;
                    if (!createSlug || createSlug === slugify(createName)) setCreateSlug(slugify(value));
                    setCreateName(value);
                  }}
                  placeholder="Acme Security"
                  autoFocus
                  className={`${fieldClass} mt-1.5`}
                />
              </div>
              <div>
                <label htmlFor="create-org-slug" className="block text-[0.78rem] font-medium text-ink">
                  Short name
                </label>
                <div className="mt-1.5 flex items-center overflow-hidden rounded-sm border border-line bg-surface focus-within:border-brand-400">
                  <span className="shrink-0 border-r border-line bg-surface-soft px-2.5 py-2 text-[0.75rem] text-muted">{host}/</span>
                  <input
                    id="create-org-slug"
                    value={createSlug}
                    onChange={(e) => setCreateSlug(slugify(e.target.value))}
                    placeholder="acme-security"
                    className="h-9 min-w-0 flex-1 bg-transparent px-2.5 text-[0.82rem] text-ink outline-none"
                  />
                </div>
                <p className="mt-1 text-[0.72rem] text-muted">Lowercase letters, numbers and dashes.</p>
              </div>
              <div>
                <label htmlFor="create-billing-email" className="block text-[0.78rem] font-medium text-ink">
                  Billing email <span className="font-normal text-muted">(optional)</span>
                </label>
                <input
                  type="email"
                  id="create-billing-email"
                  value={createBillingEmail}
                  onChange={(e) => setCreateBillingEmail(e.target.value)}
                  placeholder="billing@company.com"
                  className={`${fieldClass} mt-1.5`}
                />
              </div>
              <Button type="submit" disabled={createOrgMutation.isPending || !createName || !createSlug}>
                {createOrgMutation.isPending ? 'Creating…' : 'Create organization'}
              </Button>
            </form>
          </Card>
          <Card className="h-fit">
            <EmptyState art="organization" title="Why an organization" body="Invite teammates with roles, share reports and keep one subscription for everyone." />
          </Card>
        </div>
      </div>
    );
  }

  const handleSave = () => {
    updateMutation.mutate({ name, billingEmail, slug });
  };
  const memberCount = orgMembers.filter((m) => m.status === 'active').length;

  return (
    <div className="space-y-5">
      <PageHeader title="Organization" description="Profile, plan and ownership for your workspace." />

      {error ? <Notice tone="error">{error}</Notice> : null}

      <Card className="p-5 sm:p-6">
        <div className="flex flex-wrap items-center gap-4">
          <span className="flex size-12 items-center justify-center rounded-md bg-brand-500 text-[1rem] font-semibold text-white dark:bg-brand-400 dark:text-[var(--navy-900)]" aria-hidden="true">
            {org.name.trim().split(/\s+/).slice(0, 2).map((w) => w[0]?.toUpperCase()).join('')}
          </span>
          <div className="min-w-0 flex-1">
            <p className="truncate text-[1.05rem] font-semibold text-ink">{org.name}</p>
            <p className="truncate font-mono text-[0.75rem] text-muted">
              {host}/{org.slug}
            </p>
          </div>
          <dl className="flex gap-6 text-[0.78rem]">
            <div>
              <dt className="text-muted">Plan</dt>
              <dd className="mt-0.5 font-semibold text-ink">{getPlanName(account)}</dd>
            </div>
            <div>
              <dt className="text-muted">Members</dt>
              <dd className="mt-0.5 font-semibold text-ink">{memberCount}</dd>
            </div>
          </dl>
        </div>
        <div className="mt-5 flex flex-wrap gap-2 border-t border-line pt-4">
          <ButtonLink to="/account/team" size="sm" variant="secondary">
            Manage members
          </ButtonLink>
          <ButtonLink to="/account/billing" size="sm" variant="secondary">
            Billing and invoices
          </ButtonLink>
        </div>
      </Card>

      <Card className="p-5 sm:p-6">
        <div className="flex items-center justify-between gap-3">
          <h2 className="text-[0.95rem] font-semibold text-ink">Profile</h2>
          {mode === 'edit' ? null : (
            <Button size="sm" variant="secondary" onClick={() => setMode('edit')}>
              Edit
            </Button>
          )}
        </div>
        <div className="mt-4 grid gap-4 sm:grid-cols-2">
          <div>
            <label htmlFor="org-name" className="block text-[0.78rem] font-medium text-ink">
              Organization name
            </label>
            <input id="org-name" value={name} onChange={(e) => setName(e.target.value)} disabled={mode !== 'edit'} className={`${fieldClass} mt-1.5`} />
          </div>
          <div>
            <label htmlFor="org-slug" className="block text-[0.78rem] font-medium text-ink">
              Short name
            </label>
            <input
              id="org-slug"
              value={slug}
              onChange={(e) => setSlug(slugify(e.target.value))}
              disabled={mode !== 'edit'}
              className={`${fieldClass} mt-1.5 font-mono`}
            />
          </div>
          <div className="sm:col-span-2">
            <label htmlFor="billing-email" className="block text-[0.78rem] font-medium text-ink">
              Billing email
            </label>
            <input
              type="email"
              id="billing-email"
              value={billingEmail}
              onChange={(e) => setBillingEmail(e.target.value)}
              disabled={mode !== 'edit'}
              className={`${fieldClass} mt-1.5`}
            />
            <p className="mt-1 text-[0.72rem] text-muted">Receipts and payment notices go here.</p>
          </div>
        </div>
        {mode === 'edit' ? (
          <div className="mt-5 flex gap-2">
            <Button size="sm" onClick={handleSave} disabled={updateMutation.isPending}>
              {updateMutation.isPending ? 'Saving…' : 'Save changes'}
            </Button>
            <Button
              size="sm"
              variant="ghost"
              onClick={() => {
                setMode('view');
                setName(org.name);
                setSlug(org.slug);
                setBillingEmail(org.billingEmail);
              }}
            >
              Cancel
            </Button>
          </div>
        ) : null}
      </Card>

      {isOwner ? <DangerZone orgName={org.name} pending={deleteMutation.isPending} onDelete={() => deleteMutation.mutate()} /> : null}
    </div>
  );
}

/** Deleting needs the organization's name typed out, not just a click. */
function DangerZone({ orgName, pending, onDelete }: { orgName: string; pending: boolean; onDelete: () => void }) {
  const [open, setOpen] = useState(false);
  const [typed, setTyped] = useState('');
  return (
    <section
      className="rounded-md border p-5 sm:p-6"
      style={{ borderColor: 'color-mix(in srgb, var(--severity-critical) 35%, var(--line))' }}
    >
      <h2 className="text-[0.95rem] font-semibold text-ink">Delete organization</h2>
      <p className="mt-1 max-w-xl text-[0.8rem] leading-5 text-muted">
        Removes the organization, its member list and shared settings for everyone. This cannot be undone.
      </p>
      {open ? (
        <div className="mt-4 max-w-md space-y-3">
          <label className="block text-[0.78rem] text-muted-strong">
            Type <span className="font-semibold text-ink">{orgName}</span> to confirm
            <input
              value={typed}
              onChange={(e) => setTyped(e.target.value)}
              autoFocus
              className={`${fieldClass} mt-1.5`}
            />
          </label>
          <div className="flex gap-2">
            <Button variant="destructive" size="sm" disabled={pending || typed !== orgName} onClick={onDelete}>
              {pending ? 'Deleting…' : 'Delete permanently'}
            </Button>
            <Button variant="ghost" size="sm" onClick={() => { setOpen(false); setTyped(''); }}>
              Cancel
            </Button>
          </div>
        </div>
      ) : (
        <Button variant="secondary" size="sm" className="mt-4" onClick={() => setOpen(true)}>
          Delete organization…
        </Button>
      )}
    </section>
  );
}

export default OrganizationPage;
