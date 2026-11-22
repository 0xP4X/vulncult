import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { CalendarCheck, Plus, Trash, WarningCircle } from '@phosphor-icons/react';
import { api } from '../../lib/api';
import type { ScheduleFrequency, ScheduleStatus } from '../../lib/types';
import { cn, formatRelative } from '../../lib/utils';
import { useAccount } from './AccountLayout';
import { Button, ButtonLink } from '../../components/ui/Button';
import { Breadcrumb } from '../../components/ui/Breadcrumb';
import { Card, EmptyState, PageHeader } from '../../components/account/Cards';
import { Container } from '../../components/ui/Container';

const frequencyOptions: ScheduleFrequency[] = ['daily', 'weekly', 'monthly'];
const profileOptions = ['full', 'web', 'infrastructure', 'php'] as const;

const frequencyTone: Record<ScheduleFrequency, string> = {
  daily: 'border-brand-200 bg-brand-50 text-brand-700 dark:border-brand-500/30 dark:bg-brand-500/10 dark:text-brand-300',
  weekly: 'border-amber-200 bg-amber-50 text-amber-700 dark:border-amber-500/30 dark:bg-amber-500/10 dark:text-amber-300',
  monthly: 'border-emerald-200 bg-emerald-50 text-emerald-700 dark:border-emerald-500/30 dark:bg-emerald-500/10 dark:text-emerald-300',
};

const statusTone: Record<ScheduleStatus, string> = {
  active: 'text-emerald-700 dark:text-emerald-300',
  paused: 'text-amber-700 dark:text-amber-300',
  error: 'text-red-700 dark:text-red-300',
};

const inputClass =
  'h-9 w-full rounded border border-line bg-surface px-3 text-[0.8125rem] text-ink outline-none transition focus:border-brand-400 focus:ring-4 focus:ring-brand-500/10';

export function SchedulesPage() {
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

  const queryClient = useQueryClient();
  const [newTarget, setNewTarget] = useState('');
  const [newFrequency, setNewFrequency] = useState<ScheduleFrequency>('daily');
  const [newProfile, setNewProfile] = useState<(typeof profileOptions)[number]>('full');
  const [newPath, setNewPath] = useState('/');
  const [createError, setCreateError] = useState<string | null>(null);

  const schedulesQuery = useQuery({
    queryKey: ['account-schedules'],
    queryFn: () => api.accountSchedules(),
    staleTime: 60_000,
  });

  interface Schedule {
  id: number;
  target: string;
  frequency: ScheduleFrequency;
  status: ScheduleStatus;
  profile: string;
  run_count?: number;
  next_run_at: string;
  last_run_at?: string | null;
  last_error?: string;
}

const schedules: Schedule[] = schedulesQuery.data?.schedules ?? [];
const activeCount = schedules.filter((schedule: Schedule) => schedule.status === 'active').length;

const create = useMutation({
  mutationFn: () =>
    api.accountScheduleCreate({
      target: newTarget.trim(),
      frequency: newFrequency,
      path: newPath,
      profile: newProfile,
    }),
  onSuccess: () => {
    queryClient.invalidateQueries({ queryKey: ['account-schedules'] });
    setNewTarget('');
    setNewFrequency('daily');
    setNewProfile('full');
    setNewPath('/');
    setCreateError(null);
  },
  onError: (error: Error) =>
    setCreateError(error.message ?? 'Could not create schedule.'),
});

const update = useMutation({
  mutationFn: ({ id, payload }: { id: number; payload: { status?: ScheduleStatus; frequency?: ScheduleFrequency } }) =>
    api.accountScheduleUpdate(id, payload),
  onSuccess: () => {
    queryClient.invalidateQueries({ queryKey: ['account-schedules'] });
  },
});

const deleteSchedule = useMutation({
  mutationFn: (id: number) => api.accountScheduleDelete(id),
  onSuccess: () => {
    queryClient.invalidateQueries({ queryKey: ['account-schedules'] });
  },
  onError: (err: Error) =>
    setCreateError(err.message ?? 'Could not delete schedule.'),
});

  if (schedulesQuery.isLoading) {
    return (
      <div className="flex h-64 items-center justify-center rounded border border-line bg-surface">
        <span className="h-5 w-5 animate-spin rounded-full border-2 border-brand-500 border-t-transparent" />
      </div>
    );
  }

  return (
    <div className="space-y-5">
      <Breadcrumb
        items={[
          { label: 'Scheduled scans', current: true },
        ]}
      />
      <PageHeader
        title="Scheduled scans"
        description="Recurring assessments that run through the same pipeline as manual scans."
      />

      <Card>
        <form
          className="flex flex-col gap-3 border-b border-line p-4 lg:flex-row lg:items-end"
          onSubmit={(event) => {
            event.preventDefault();
            setCreateError(null);
            create.mutate();
          }}
        >
          <label className="block min-w-0 flex-1">
            <span className="text-[0.78rem] font-semibold text-muted">Target</span>
            <input
              value={newTarget}
              onChange={(event) => setNewTarget(event.target.value)}
              placeholder="https://example.com/"
              required
              className={`${inputClass} mt-1`}
            />
          </label>
          <label className="block lg:w-40">
            <span className="text-[0.78rem] font-semibold text-muted">Frequency</span>
            <select
              value={newFrequency}
              onChange={(event) => setNewFrequency(event.target.value as ScheduleFrequency)}
              className={`${inputClass} mt-1`}
            >
              {frequencyOptions.map((option) => (
                <option key={option} value={option} className="capitalize">
                  {option[0].toUpperCase() + option.slice(1)}
                </option>
              ))}
            </select>
          </label>
          <label className="block lg:w-48">
            <span className="text-[0.78rem] font-semibold text-muted">Profile</span>
            <select
              value={newProfile}
              onChange={(event) => setNewProfile(event.target.value as (typeof profileOptions)[number])}
              className={`${inputClass} mt-1`}
            >
              {profileOptions.map((option) => (
                <option key={option} value={option}>
                  {option[0].toUpperCase() + option.slice(1)}
                </option>
              ))}
            </select>
          </label>
          <label className="block lg:w-32">
            <span className="text-[0.78rem] font-semibold text-muted">Path</span>
            <input
              value={newPath}
              onChange={(event) => setNewPath(event.target.value)}
              placeholder="/"
              className={`${inputClass} mt-1`}
            />
          </label>
          <Button type="submit" size="md" disabled={create.isPending} className="shrink-0">
            <Plus className="h-3.5 w-3.5" weight="bold" />
            {create.isPending ? 'Creating…' : 'Schedule scan'}
          </Button>
        </form>
        {createError ? (
          <p className="border-t border-red-200 bg-red-50 px-4 py-2.5 text-[0.78rem] font-medium text-red-700 dark:border-red-500/25 dark:bg-red-500/10 dark:text-red-300">
            {createError}
          </p>
        ) : null}

        {schedules.length ? (
          <div className="divide-y divide-line">
            {schedules.map((schedule) => {
              const paused = schedule.status !== 'active';
              return (
                <div
                  key={schedule.id}
                  className="flex flex-col gap-3 px-4 py-3.5 transition hover:bg-surface-soft/40 sm:flex-row sm:items-center"
                >
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span
                        className={cn(
                          'rounded border px-1.5 py-0.5 text-[0.62rem] font-bold uppercase tracking-[0.06em]',
                          frequencyTone[schedule.frequency],
                        )}
                      >
                        {schedule.frequency}
                      </span>
                      <span className={cn('text-[0.72rem] font-semibold', statusTone[schedule.status])}>
                        {schedule.status}
                      </span>
                      {schedule.profile !== 'full' ? (
                        <span className="text-[0.72rem] text-muted">{schedule.profile} profile</span>
                      ) : null}
                      {schedule.run_count ? (
                        <span className="text-[0.72rem] text-muted">
                          {schedule.run_count} run{schedule.run_count === 1 ? '' : 's'}
                        </span>
                      ) : null}
                    </div>
                    <p className="mt-1 truncate text-[0.84rem] font-medium text-ink">{schedule.target}</p>
                    <p className="mt-0.5 text-[0.72rem] text-muted">
                      {paused ? 'Paused' : `Next run ${formatRelative(schedule.next_run_at)}`}
                      {schedule.last_run_at ? ` · Last run ${formatRelative(schedule.last_run_at)}` : ''}
                    </p>
                    {schedule.last_error ? (
                      <p className="mt-1 text-[0.72rem] font-medium text-red-600 dark:text-red-400">
                        {schedule.last_error}
                      </p>
                    ) : null}
                  </div>
                  <div className="flex shrink-0 items-center gap-2">
                    {schedule.status === 'active' ? (
                      <Button
                        variant="secondary"
                        size="sm"
                        disabled={update.isPending}
                        onClick={() => update.mutate({ id: schedule.id, payload: { status: 'paused' } })}
                      >
                        Pause
                      </Button>
                    ) : (
                      <Button
                        size="sm"
                        disabled={update.isPending}
                        onClick={() => update.mutate({ id: schedule.id, payload: { status: 'active' } })}
                      >
                        Resume
                      </Button>
                    )}
                    <Button
                      variant="secondary"
                      size="sm"
                      disabled={deleteSchedule.isPending}
                      onClick={() => {
                        if (window.confirm('Delete this scheduled scan? This cannot be undone.')) {
                          deleteSchedule.mutate(schedule.id);
                        }
                      }}
                    >
                      <Trash className="h-3.5 w-3.5" />
                      Delete
                    </Button>
                  </div>
                </div>
              );
            })}
          </div>
        ) : (
          <EmptyState
            icon={CalendarCheck}
            title="No schedules yet"
            body="Add a target above to have VulnCult re-test it automatically every day, week, or month."
          >
            <ButtonLink to="/account/new" variant="secondary" size="sm">
              <Plus className="h-3.5 w-3.5" weight="bold" />
              Run a one-off assessment
            </ButtonLink>
          </EmptyState>
        )}
      </Card>

      <p className="flex items-start gap-2 text-[0.8125rem] leading-6 text-muted">
        <WarningCircle className="mt-1 h-3.5 w-3.5 shrink-0" />
        Schedules run only while your subscription is active. Pausing keeps the schedule; resuming
        restarts the timer from that moment.
      </p>
    </div>
  );
}
