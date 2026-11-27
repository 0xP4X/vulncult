import { useState } from 'react';
import { useMutation, useQueryClient } from '@tanstack/react-query';
import { api } from '../../lib/api';
import type { Organization } from '../../lib/types';
import { Button, ButtonLink } from '../../components/ui/Button';
import { PageHeader } from '../../components/account/Cards';
import { Breadcrumb } from '../../components/ui/Breadcrumb';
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
  const isOwner = org?.members?.some((m) => m.userId === userId && m.role === 'owner') || false;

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

  if (!org) {
    return (
      <>
          <PageHeader title="Organization" description="Create an organization to manage billing and members." />
          <div className="mt-6 max-w-xl">
            <div className="rounded-sm border border-line bg-surface p-6">
              <h2 className="mb-1 text-[0.9rem] font-semibold text-ink">Create your organization</h2>
              <p className="mb-5 text-[0.8rem] text-muted">
                You don't have an organization yet. Create one to manage team members, billing, and settings.
              </p>

              {createError ? (
                <div className="mb-4 rounded-sm border border-red-200 bg-red-50/60 px-4 py-3 text-[0.82rem] text-red-700 dark:border-red-500/25 dark:bg-red-500/[0.07] dark:text-red-300">
                  {createError}
                </div>
              ) : null}

              <div className="space-y-4">
                <div>
                  <label htmlFor="create-org-name" className="mb-1.5 block text-[0.78rem] font-medium text-ink">
                    Organization name
                  </label>
                  <input
                    type="text"
                    id="create-org-name"
                    value={createName}
                    onChange={(e) => setCreateName(e.target.value)}
                    placeholder="My Company"
                    className={fieldClass}
                  />
                </div>
                <div>
                  <label htmlFor="create-org-slug" className="mb-1.5 block text-[0.78rem] font-medium text-ink">
                    Slug
                  </label>
                  <div className="flex items-center gap-2">
                    <span className="text-[0.78rem] text-muted">vulncult.fly.dev/</span>
                    <input
                      type="text"
                      id="create-org-slug"
                      value={createSlug}
                      onChange={(e) => setCreateSlug(e.target.value.toLowerCase().replace(/[^a-z0-9-]/g, ''))}
                      placeholder="my-company"
                      className={`${fieldClass} flex-1`}
                    />
                  </div>
                </div>
                <div>
                  <label htmlFor="create-billing-email" className="mb-1.5 block text-[0.78rem] font-medium text-ink">
                    Billing email (optional)
                  </label>
                  <input
                    type="email"
                    id="create-billing-email"
                    value={createBillingEmail}
                    onChange={(e) => setCreateBillingEmail(e.target.value)}
                    placeholder="billing@company.com"
                    className={fieldClass}
                  />
                </div>
                <Button
                  onClick={() =>
                    createOrgMutation.mutate({ name: createName, slug: createSlug, billingEmail: createBillingEmail })
                  }
                  disabled={createOrgMutation.isPending || !createName || !createSlug}
                  className="w-full"
                >
                  {createOrgMutation.isPending ? 'Creating…' : 'Create organization'}
                </Button>
              </div>
            </div>
          </div>
      </>
    );
  }

  const handleSave = () => {
    updateMutation.mutate({ name, billingEmail, slug });
  };

  const handleDelete = () => {
    if (window.confirm('Are you sure you want to delete this organization? This action cannot be undone.')) {
      deleteMutation.mutate();
    }
  };

  return (
    <>
        <Breadcrumb
          items={[
            { label: 'Settings', href: '/account/organization' },
            { label: 'Organization', current: true },
          ]}
        />
        <PageHeader title="Organization" description="Manage your organization's settings, billing, and members." />

        <div className="mt-6 space-y-6">
          <div className="rounded-sm border border-line bg-surface p-6">
            <h2 className="mb-4 text-[0.9rem] font-semibold text-ink">Organization profile</h2>
            <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
              <div>
                <label htmlFor="org-name" className="mb-1.5 block text-[0.78rem] font-medium text-ink">
                  Organization name
                </label>
                <input
                  type="text"
                  id="org-name"
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  disabled={mode !== 'edit'}
                  className={fieldClass}
                />
              </div>
              <div>
                <label htmlFor="org-slug" className="mb-1.5 block text-[0.78rem] font-medium text-ink">
                  Slug
                </label>
                <div className="flex items-center gap-2">
                  <span className="text-[0.78rem] text-muted">vulncult.fly.dev/</span>
                  <input
                    type="text"
                    id="org-slug"
                    value={slug}
                    onChange={(e) => setSlug(e.target.value)}
                    disabled={mode !== 'edit'}
                    className={`${fieldClass} flex-1`}
                  />
                </div>
              </div>
              <div className="sm:col-span-2">
                <label htmlFor="billing-email" className="mb-1.5 block text-[0.78rem] font-medium text-ink">
                  Billing email
                </label>
                <input
                  type="email"
                  id="billing-email"
                  value={billingEmail}
                  onChange={(e) => setBillingEmail(e.target.value)}
                  disabled={mode !== 'edit'}
                  className={fieldClass}
                />
              </div>
              <div className="flex gap-2 sm:col-span-2">
                {mode === 'edit' ? (
                  <>
                    <Button
                      variant="secondary"
                      onClick={() => {
                        setMode('view');
                        setName(org.name);
                        setSlug(org.slug);
                        setBillingEmail(org.billingEmail);
                      }}
                    >
                      Cancel
                    </Button>
                    <Button onClick={handleSave} disabled={updateMutation.isPending}>
                      {updateMutation.isPending ? 'Saving…' : 'Save changes'}
                    </Button>
                  </>
                ) : (
                  <Button variant="primary" onClick={() => setMode('edit')}>
                    Edit profile
                  </Button>
                )}
              </div>
            </div>

            {error ? (
              <div className="mt-4 rounded-sm border border-red-200 bg-red-50/60 px-4 py-3 text-[0.82rem] text-red-700 dark:border-red-500/25 dark:bg-red-500/[0.07] dark:text-red-300">
                {error}
              </div>
            ) : null}
          </div>

          <div className="rounded-sm border border-line bg-surface p-6">
            <h2 className="mb-4 text-[0.9rem] font-semibold text-ink">Billing</h2>
            <div className="grid gap-4 sm:grid-cols-2">
              <div className="flex items-center justify-between border-b border-line py-3">
                <div>
                  <p className="font-medium text-ink">Plan</p>
                  <p className="text-[0.78rem] text-muted">Current plan details</p>
                </div>
                <ButtonLink to="/account/billing" variant="secondary" size="sm">
                  Manage billing
                </ButtonLink>
              </div>
              <div className="flex items-center justify-between border-b border-line py-3">
                <div>
                  <p className="font-medium text-ink">Payment method</p>
                  <p className="text-[0.78rem] text-muted">No payment method on file</p>
                </div>
                <ButtonLink to="/account/billing" variant="secondary" size="sm">
                  Add payment method
                </ButtonLink>
              </div>
              <div className="flex items-center justify-between border-b border-line py-3">
                <div>
                  <p className="font-medium text-ink">Invoices</p>
                  <p className="text-[0.78rem] text-muted">View and download invoices</p>
                </div>
                <ButtonLink to="/account/billing#invoices" variant="secondary" size="sm">
                  View invoices
                </ButtonLink>
              </div>
            </div>
          </div>

          {isOwner ? (
            <div className="rounded-sm border border-red-200/50 bg-red-50/30 p-6 dark:bg-red-500/10">
              <h2 className="mb-2 text-[0.9rem] font-semibold text-red-700 dark:text-red-300">Danger zone</h2>
              <p className="mb-4 text-[0.8rem] text-muted">
                Once you delete your organization, there is no going back. Please be certain.
              </p>
              <Button
                variant="destructive"
                onClick={handleDelete}
                disabled={deleteMutation.isPending}
                className="w-full"
              >
                {deleteMutation.isPending ? 'Deleting…' : 'Delete organization'}
              </Button>
            </div>
          ) : null}
        </div>
    </>
  );
}

export default OrganizationPage;
