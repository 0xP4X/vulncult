import { useState } from 'react';
import { useMutation, useQueryClient } from '@tanstack/react-query';
import { useNavigate } from 'react-router-dom';
import {
  CheckCircle,
  SignOut,
  Trash,
  UserCircle,
  WarningCircle,
} from '@phosphor-icons/react';
import { api } from '../../lib/api';
import { formatDay } from '../../lib/utils';
import { useAccount } from './AccountLayout';
import { Button, ButtonLink } from '../../components/ui/Button';
import { Breadcrumb } from '../../components/ui/Breadcrumb';
import {
  Card,
  CardHeader,
  EmptyState,
  Notice,
  StatCard,
} from '../../components/account/Cards';

function Feedback({ tone, children }: { tone: 'success' | 'error'; children: React.ReactNode }) {
  const success = tone === 'success';
  return (
    <p
      role={success ? 'status' : 'alert'}
      className={
        success
          ? 'flex items-start gap-2 rounded border border-emerald-200 bg-emerald-50 px-3 py-2 text-[0.8125rem] font-medium text-emerald-800 dark:border-emerald-500/25 dark:bg-emerald-500/10 dark:text-emerald-200'
          : 'flex items-start gap-2 rounded border border-red-200 bg-red-50 px-3 py-2 text-[0.8125rem] font-medium text-red-700 dark:border-red-500/25 dark:bg-red-500/10 dark:text-red-300'
      }
    >
      {success ? (
        <CheckCircle className="mt-0.5 h-3.5 w-3.5 shrink-0" weight="fill" />
      ) : (
        <WarningCircle className="mt-0.5 h-3.5 w-3.5 shrink-0" weight="fill" />
      )}
      {children}
    </p>
  );
}

export function SettingsPage() {
  const { account, refresh } = useAccount();
  const [name, setName] = useState(account.user.name);
  const [company, setCompany] = useState(account.profile.company);
  const [marketing, setMarketing] = useState(account.profile.marketing_opt_in);
  const [profileMessage, setProfileMessage] = useState('');
  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [passwordMessage, setPasswordMessage] = useState('');
  const [deletePassword, setDeletePassword] = useState('');
  const [deleteConfirm, setDeleteConfirm] = useState('');
  const [deleteMessage, setDeleteMessage] = useState('');
  const navigate = useNavigate();
  const queryClient = useQueryClient();

  const profile = useMutation({
    mutationFn: () => api.updateProfile({ name, company, marketing_opt_in: marketing }),
    onSuccess: async () => {
      setProfileMessage('Profile updated.');
      await refresh();
      window.setTimeout(() => setProfileMessage(''), 2500);
    },
    onError: (error) =>
      setProfileMessage(error instanceof Error ? error.message : 'Could not update profile.'),
  });

  const password = useMutation({
    mutationFn: () => api.changePassword(currentPassword, newPassword),
    onSuccess: () => {
      setPasswordMessage('Password changed.');
      setCurrentPassword('');
      setNewPassword('');
      setConfirmPassword('');
      window.setTimeout(() => setPasswordMessage(''), 3000);
    },
    onError: (error) =>
      setPasswordMessage(error instanceof Error ? error.message : 'Could not change password.'),
  });

  const remove = useMutation({
    mutationFn: () => api.deleteAccount(deletePassword, deleteConfirm),
    onSuccess: () => {
      queryClient.clear();
      navigate('/', { replace: true });
    },
    onError: (error) =>
      setDeleteMessage(error instanceof Error ? error.message : 'Could not delete the account.'),
  });

  const logout = useMutation({
    mutationFn: api.logout,
    onSuccess: () => {
      queryClient.clear();
      navigate('/', { replace: true });
    },
  });

  const passwordMismatch = Boolean(confirmPassword) && newPassword !== confirmPassword;
  const passwordError = passwordMessage && !passwordMessage.startsWith('Password changed');

  return (
    <div className="grid gap-5 xl:grid-cols-[minmax(0,1.2fr)_320px]">
      <div className="space-y-5">
        <Breadcrumb
          items={[
            { label: 'Settings', current: true },
          ]}
        />
        <Card className="rounded-lg border border-line bg-surface p-5 shadow-soft sm:p-6">
          <div className="flex items-center gap-2.5">
            <span className="flex h-9 w-9 items-center justify-center rounded bg-surface-soft text-brand-600 dark:text-brand-300">
              <UserCircle className="h-5 w-5" />
            </span>
            <div>
              <h2 className="font-display text-[1.125rem] font-semibold text-ink">Profile</h2>
              <p className="mt-1 text-[0.8125rem] leading-6 text-muted">
                How your account appears across VulnCult.
              </p>
            </div>
          </div>

          <form
            className="mt-5 space-y-4"
            onSubmit={(event) => {
              event.preventDefault();
              setProfileMessage('');
              profile.mutate();
            }}
          >
            <div className="grid gap-4 sm:grid-cols-2">
              <label className="block">
                <span className="text-[0.8125rem] font-semibold text-ink">Name</span>
                <input
                  value={name}
                  onChange={(event) => setName(event.target.value)}
                  required
                  autoComplete="name"
                  className="mt-1.5 h-10 w-full rounded border border-line bg-surface px-3 text-[0.875rem] text-ink outline-none transition focus:border-brand-400 focus:ring-4 focus:ring-brand-500/10"
                />
              </label>
              <label className="block">
                <span className="text-[0.8125rem] font-semibold text-ink">Company</span>
                <input
                  value={company}
                  onChange={(event) => setCompany(event.target.value)}
                  autoComplete="organization"
                  className="mt-1.5 h-10 w-full rounded border border-line bg-surface px-3 text-[0.875rem] text-ink outline-none transition focus:border-brand-400 focus:ring-4 focus:ring-brand-500/10"
                />
              </label>
            </div>

            <label className="block">
              <span className="text-[0.8125rem] font-semibold text-ink">Email</span>
              <input
                value={account.user.email}
                readOnly
                className="mt-1.5 h-10 w-full cursor-not-allowed rounded border border-line bg-surface-soft px-3 text-[0.875rem] text-muted outline-none"
              />
              <span className="mt-1 block text-[0.8125rem] text-muted">
                Contact support if you need to change the email on your account.
              </span>
            </label>

            <label className="flex items-start gap-2.5 rounded border border-line bg-surface-soft/50 p-3 text-[0.8125rem] leading-6 text-muted">
              <input
                type="checkbox"
                checked={marketing}
                onChange={(event) => setMarketing(event.target.checked)}
                className="mt-0.5 h-4 w-4 rounded border-line text-brand-500 focus:ring-brand-500"
              />
              <span>
                Send product updates and occasional assessment guidance. Account and billing messages are always sent.
              </span>
            </label>
            {profileMessage ? (
              <Feedback tone={profileMessage === 'Profile updated.' ? 'success' : 'error'}>
                {profileMessage}
              </Feedback>
            ) : null}
            <div className="flex justify-end">
              <Button type="submit" size="sm" disabled={profile.isPending}>
                {profile.isPending ? 'Saving…' : 'Save profile'}
              </Button>
            </div>
          </form>
        </Card>

        <Card className="rounded-lg border border-line bg-surface p-5 shadow-soft sm:p-6">
          <h2 className="font-display text-[1.125rem] font-semibold text-ink">Change password</h2>
          <p className="mt-1 text-[0.8125rem] leading-6 text-muted">
            Use at least 12 characters. Your current session stays signed in after the change.
          </p>
          <form
            className="mt-4 space-y-4"
            onSubmit={(event) => {
              event.preventDefault();
              if (newPassword !== confirmPassword) {
                setPasswordMessage('New passwords do not match.');
                return;
              }
              setPasswordMessage('');
              password.mutate();
            }}
          >
            <label className="block">
              <span className="text-[0.8125rem] font-semibold text-ink">Current password</span>
              <input
                type="password"
                value={currentPassword}
                onChange={(event) => setCurrentPassword(event.target.value)}
                required
                autoComplete="current-password"
                className="mt-1.5 h-10 w-full rounded border border-line bg-surface px-3 text-[0.875rem] text-ink outline-none transition focus:border-brand-400 focus:ring-4 focus:ring-brand-500/10"
              />
            </label>
            <div className="grid gap-4 sm:grid-cols-2">
              <label className="block">
                <span className="text-[0.8125rem] font-semibold text-ink">New password</span>
                <input
                  type="password"
                  value={newPassword}
                  onChange={(event) => setNewPassword(event.target.value)}
                  required
                  minLength={12}
                  autoComplete="new-password"
                  className="mt-1.5 h-10 w-full rounded border border-line bg-surface px-3 text-[0.875rem] text-ink outline-none transition focus:border-brand-400 focus:ring-4 focus:ring-brand-500/10"
                />
              </label>
              <label className="block">
                <span className="text-[0.8125rem] font-semibold text-ink">Confirm new password</span>
                <input
                  type="password"
                  value={confirmPassword}
                  onChange={(event) => setConfirmPassword(event.target.value)}
                  required
                  minLength={12}
                  autoComplete="new-password"
                  aria-invalid={passwordMismatch}
                  className="mt-1.5 h-10 w-full rounded border border-line bg-surface px-3 text-[0.875rem] text-ink outline-none transition focus:border-brand-400 focus:ring-4 focus:ring-brand-500/10"
                />
              </label>
            </div>
            {passwordMismatch ? (
              <Feedback tone="error">New passwords do not match.</Feedback>
            ) : null}
            {passwordMessage && !passwordMismatch ? (
              <Feedback tone={passwordError ? 'error' : 'success'}>
                {passwordMessage}
              </Feedback>
            ) : null}
            <div className="flex justify-end">
              <Button type="submit" size="sm" disabled={password.isPending || passwordMismatch}>
                {password.isPending ? 'Changing…' : 'Change password'}
              </Button>
            </div>
          </form>
        </Card>

        <Card className="rounded-lg border border-red-200 bg-red-50/60 p-5 shadow-soft dark:border-red-500/25 dark:bg-red-500/[0.08] sm:p-6">
          <div className="flex items-center gap-2.5">
            <span className="flex h-9 w-9 items-center justify-center rounded bg-red-50 text-red-600 dark:bg-red-500/10 dark:text-red-300">
              <Trash className="h-5 w-5" />
            </span>
            <div>
              <h2 className="font-display text-[1.125rem] font-semibold text-ink">Delete account</h2>
              <p className="mt-1 text-[0.8125rem] leading-6 text-muted">
                This removes your saved reports and account access. An active Paystack subscription must be
                canceled first; otherwise deletion is blocked. Billing records required for tax and accounting may be retained.
              </p>
            </div>
          </div>
          <form
            className="mt-4 space-y-4"
            onSubmit={(event) => {
              event.preventDefault();
              setDeleteMessage('');
              remove.mutate();
            }}
          >
            <div className="grid gap-4 sm:grid-cols-2">
              <label className="block">
                <span className="text-[0.8125rem] font-semibold text-ink">Current password</span>
                <input
                  type="password"
                  value={deletePassword}
                  onChange={(event) => setDeletePassword(event.target.value)}
                  required
                  autoComplete="current-password"
                  className="mt-1.5 h-10 w-full rounded border border-line bg-surface px-3 text-[0.875rem] text-ink outline-none transition focus:border-red-400 focus:ring-4 focus:ring-red-500/10"
                />
              </label>
              <label className="block">
                <span className="text-[0.8125rem] font-semibold text-ink">Type your email to confirm</span>
                <input
                  value={deleteConfirm}
                  onChange={(event) => setDeleteConfirm(event.target.value)}
                  required
                  autoComplete="off"
                  placeholder={account.user.email}
                  className="mt-1.5 h-10 w-full rounded border border-line bg-surface px-3 text-[0.875rem] text-ink outline-none transition focus:border-red-400 focus:ring-4 focus:ring-red-500/10"
                />
              </label>
            </div>
            {deleteMessage ? (
              <Feedback tone="error">{deleteMessage}</Feedback>
            ) : null}
            <div className="flex justify-end">
              <Button
                type="submit"
                size="sm"
                disabled={remove.isPending}
                className="bg-red-600 hover:bg-red-700 text-[0.8125rem] font-semibold"
              >
                <Trash className="h-3.5 w-3.5" />
                {remove.isPending ? 'Deleting…' : 'Delete account'}
              </Button>
            </div>
          </form>
        </Card>
      </div>

      <aside className="space-y-4">
        <Card>
          <h3 className="text-[0.875rem] font-semibold text-ink">Account details</h3>
          <dl className="mt-3 space-y-3 text-[0.8125rem]">
            <div className="flex items-center justify-between gap-3">
              <dt className="text-muted">Plan</dt>
              <dd className="font-semibold text-ink">{account.entitlements.plan_name}</dd>
            </div>
            <div className="flex items-center justify-between gap-3">
              <dt className="text-muted">Member since</dt>
              <dd className="font-semibold text-ink">{formatDay(account.user.joined_at)}</dd>
            </div>
            <div className="flex items-center justify-between gap-3">
              <dt className="text-muted">Active keys</dt>
              <dd className="font-semibold text-ink">{account.active_key_count}</dd>
            </div>
          </dl>
        </Card>

        <Card>
          <h3 className="text-[0.875rem] font-semibold text-ink">Session</h3>
          <p className="mt-1 text-[0.8125rem] leading-6 text-muted">
            Signing out ends this browser session. API keys remain active until you revoke them.
          </p>
          <Button
            variant="secondary"
            size="sm"
            className="mt-3 w-full"
            disabled={logout.isPending}
            onClick={() => logout.mutate()}
          >
            <SignOut className="h-3.5 w-3.5" />
            {logout.isPending ? 'Signing out…' : 'Sign out'}
          </Button>
        </Card>
      </aside>
    </div>
  );
}