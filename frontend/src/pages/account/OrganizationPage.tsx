import { useState } from 'react';
import { useMutation, useQueryClient } from '@tanstack/react-query';
import { Link } from 'react-router-dom';
import {
  Building,
  CheckCircle,
  Globe,
  EnvelopeSimple,
  Plus,
  Shield,
  Trash,
  User,
  Users,
  X,
} from '@phosphor-icons/react';
import { api } from '../../lib/api';
import type { Organization } from '../../lib/types';
import { cn, getPlanName } from '../../lib/utils';
import { Button, ButtonLink } from '../../components/ui/Button';
import { Container } from '../../components/ui/Container';
import { SectionHeading } from '../../components/ui/SectionHeading';
import { Breadcrumb } from '../../components/ui/Breadcrumb';
import { useAccount } from './AccountLayout';

interface OrganizationPageProps {
  organization?: Organization;
  currentUserId?: string;
}

export function OrganizationPage({ organization, currentUserId }: OrganizationPageProps) {
  const { account } = useAccount();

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
  const userId = currentUserId || account.user.id;

  const [mode, setMode] = useState<'view' | 'edit'>('view');
  const [name, setName] = useState(org?.name || '');
  const [slug, setSlug] = useState(org?.slug || '');
  const [billingEmail, setBillingEmail] = useState(org?.billingEmail || '');
  const [error, setError] = useState('');
  const [createError, setCreateError] = useState('');

  const queryClient = useQueryClient();

  const isOwner = org?.members?.some(m => m.userId === userId && m.role === 'owner') || false;

  const createOrgMutation = useMutation({
    mutationFn: (data: { name: string; slug: string; billingEmail?: string }) =>
      api.post('/api/organizations/create', data),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['account'] });
    },
    onError: (err) => setCreateError(err instanceof Error ? err.message : 'Failed to create organization'),
  });

  if (!org) {
    const [createName, setCreateName] = useState('');
    const [createSlug, setCreateSlug] = useState('');
    const [createBillingEmail, setCreateBillingEmail] = useState('');

    return (
      <section className="py-6 sm:py-8">
        <Container>
          <SectionHeading
            eyebrow="Organization Settings"
            title="Organization settings"
            description="Manage your organization's settings, billing, and members."
          />
          <div className="mt-8 max-w-xl mx-auto">
            <div className="rounded-lg border border-line bg-surface p-6">
              <h3 className="mb-4 font-semibold text-ink">Create your organization</h3>
              <p className="text-muted mb-6">You don't have an organization yet. Create one to manage team members, billing, and settings.</p>

              {createError && (
                <div className="mb-4 rounded border border-red-200 bg-red-50/60 px-4 py-3 text-red-700 dark:border-red-500/25 dark:bg-red-500/[0.07] dark:text-red-300">
                  {createError}
                </div>
              )}

              <div className="space-y-4">
                <div>
                  <label htmlFor="create-org-name" className="block text-[0.8125rem] font-medium text-ink mb-1.5">
                    Organization name
                  </label>
                  <input
                    type="text"
                    id="create-org-name"
                    value={createName}
                    onChange={(e) => setCreateName(e.target.value)}
                    placeholder="My Company"
                    className="h-10 w-full rounded border border-line bg-surface px-3 text-[0.875rem] text-ink outline-none transition focus:border-brand-400"
                  />
                </div>
                <div>
                  <label htmlFor="create-org-slug" className="block text-[0.8125rem] font-medium text-ink mb-1.5">
                    Slug
                  </label>
                  <div className="flex items-center gap-2">
                    <span className="text-[0.875rem] text-muted">vulncult.fly.dev/</span>
                    <input
                      type="text"
                      id="create-org-slug"
                      value={createSlug}
                      onChange={(e) => setCreateSlug(e.target.value.toLowerCase().replace(/[^a-z0-9-]/g, ''))}
                      placeholder="my-company"
                      className="h-10 flex-1 rounded border border-line bg-surface px-3 text-[0.875rem] text-ink outline-none transition focus:border-brand-400"
                    />
                  </div>
                </div>
                <div>
                  <label htmlFor="create-billing-email" className="block text-[0.8125rem] font-medium text-ink mb-1.5">
                    Billing email (optional)
                  </label>
                  <input
                    type="email"
                    id="create-billing-email"
                    value={createBillingEmail}
                    onChange={(e) => setCreateBillingEmail(e.target.value)}
                    placeholder="billing@company.com"
                    className="h-10 w-full rounded border border-line bg-surface px-3 text-[0.875rem] text-ink outline-none transition focus:border-brand-400"
                  />
                </div>
                <Button
                  onClick={() => createOrgMutation.mutate({ name: createName, slug: createSlug, billingEmail: createBillingEmail })}
                  disabled={createOrgMutation.isPending || !createName || !createSlug}
                  className="w-full"
                >
                  {createOrgMutation.isPending ? 'Creating…' : 'Create organization'}
                </Button>
              </div>
            </div>
          </div>
        </Container>
      </section>
    );
  }

  const updateMutation = useMutation({
    mutationFn: (data: { name: string; billingEmail: string; slug: string }) =>
      api.patch(`/api/organizations/${org.id}`, { name: data.name, billingEmail: data.billingEmail, slug: data.slug }),
    onSuccess: () => {
      setMode('view');
    },
    onError: (err) => setError(err instanceof Error ? err.message : 'Failed to update organization'),
  });

  const deleteMutation = useMutation({
    mutationFn: () => api.delete(`/api/organizations/${org.id}`),
    onSuccess: () => {
      window.location.href = '/account';
    },
    onError: (err) => setError(err instanceof Error ? err.message : 'Failed to delete organization'),
  });

  const handleSave = () => {
    updateMutation.mutate({ name, billingEmail, slug });
  };

  const handleDelete = () => {
    if (window.confirm('Are you sure you want to delete this organization? This action cannot be undone.')) {
      deleteMutation.mutate();
    }
  };

  return (
    <section className="py-6 sm:py-8">
      <Container>
        <Breadcrumb
          items={[
            { label: 'Settings', href: '/account/organization' },
            { label: 'Organization', current: true },
          ]}
        />
        <SectionHeading
          eyebrow="Organization Settings"
          title="Organization settings"
          description="Manage your organization's settings, billing, and members."
        />

        <div className="mt-8 space-y-8">
          {/* Profile Section */}
          <div className="rounded-lg border border-line bg-surface p-6">
            <h3 className="mb-4 font-semibold text-ink">Organization profile</h3>
            <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
              <div>
                <label htmlFor="org-name" className="block text-[0.8125rem] font-medium text-ink mb-1.5">
                  Organization name
                </label>
                <input
                  type="text"
                  id="org-name"
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  className="h-10 w-full rounded border border-line bg-surface px-3 text-[0.875rem] text-ink outline-none transition focus:border-brand-400"
                />
              </div>
              <div>
                <label htmlFor="org-slug" className="block text-[0.8125rem] font-medium text-ink mb-1.5">
                  Slug
                </label>
                <div className="flex items-center gap-2">
                  <span className="text-[0.875rem] text-muted">vulncult.fly.dev/</span>
                  <input
                    type="text"
                    id="org-slug"
                    value={slug}
                    onChange={(e) => setSlug(e.target.value)}
                    className="h-10 flex-1 rounded border border-line bg-surface px-3 text-[0.875rem] text-ink outline-none transition focus:border-brand-400"
                  />
                </div>
              </div>
              <div className="sm:col-span-2">
                <label htmlFor="billing-email" className="block text-[0.8125rem] font-medium text-ink mb-1.5">
                  Billing email
                </label>
                <input
                  type="email"
                  id="billing-email"
                  value={billingEmail}
                  onChange={(e) => setBillingEmail(e.target.value)}
                  className="h-10 w-full rounded border border-line bg-surface px-3 text-[0.875rem] text-ink outline-none transition focus:border-brand-400"
                />
              </div>
              <div className="sm:col-span-2 flex gap-2">
                {mode === 'edit' ? (
                  <>
                    <Button variant="secondary" onClick={() => { setMode('view'); setName(org.name); setSlug(org.slug); setBillingEmail(org.billingEmail); }}>
                      <X className="h-3.5 w-3.5" />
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

            {error && (
              <div className="mt-4 rounded border border-red-200 bg-red-50/60 px-4 py-3 text-red-700 dark:border-red-500/25 dark:bg-red-500/[0.07] dark:text-red-300">
                {error}
              </div>
            )}
          </div>

          {/* Billing Section */}
          <div className="rounded-lg border border-line bg-surface p-6">
            <h3 className="mb-4 font-semibold text-ink">Billing</h3>
            <div className="grid gap-4 sm:grid-cols-2">
              <div className="flex items-center justify-between py-3 border-b border-line">
                <div>
                  <p className="font-medium text-ink">Plan</p>
                  <p className="text-sm text-muted">Current plan details</p>
                </div>
                <ButtonLink to="/account/billing" variant="secondary" size="sm">
                  Manage billing
                </ButtonLink>
              </div>
              <div className="flex items-center justify-between py-3 border-b border-line">
                <div>
                  <p className="font-medium text-ink">Payment method</p>
                  <p className="text-sm text-muted">No payment method on file</p>
                </div>
                <ButtonLink to="/account/billing" variant="secondary" size="sm">
                  Add payment method
                </ButtonLink>
              </div>
              <div className="flex items-center justify-between py-3 border-b border-line">
                <div>
                  <p className="font-medium text-ink">Invoices</p>
                  <p className="text-sm text-muted">View and download invoices</p>
                </div>
                <ButtonLink to="/account/billing#invoices" variant="secondary" size="sm">
                  View invoices
                </ButtonLink>
              </div>
            </div>
          </div>

          {/* Danger Zone */}
          {isOwner && (
            <div className="rounded-lg border border-red-200/50 bg-red-50/30 dark:bg-red-500/10 p-6">
              <h3 className="mb-4 font-semibold text-red-700 dark:text-red-300 flex items-center gap-2">
                <svg className="h-5 w-5" fill="none" stroke="currentColor" viewBox="0 0 24 24" strokeWidth="2">
                  <path strokeLinecap="round" strokeLinejoin="round" d="M12 9v2m0 0h.01m-6.938 4h13.856c.54.01.911.556.911 1.195 0 .627-.37 1.168-.911 1.195H4.21c-.54.01-.91-.556-.911-1.195 0-.627.37-1.168.911-1.195h13.856z" strokeWidth="2" />
                  <path strokeLinecap="round" strokeLinejoin="round" d="M15 12H9m12 0a9 9 0 11-18 0 9 9 0 0118 0z" strokeWidth="2" />
                </svg>
                <span className="font-semibold text-red-700 dark:text-red-300">Danger zone</span>
              </h3>
              <p className="text-muted mb-4">Once you delete your organization, there is no going back. Please be certain.</p>
              <Button
                variant="destructive"
                onClick={handleDelete}
                disabled={deleteMutation.isPending}
                className="w-full"
              >
                {deleteMutation.isPending ? 'Deleting…' : 'Delete organization'}
              </Button>
            </div>
          )}
        </div>
      </Container>
    </section>
  );
}

export default OrganizationPage;