import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { api } from '../../lib/api';
import type { ScheduleFrequency, ScheduleStatus } from '../../lib/types';
import { cn, formatRelative } from '../../lib/utils';
import { useAccount } from './AccountLayout';
import { Button, ButtonLink } from '../../components/ui/Button';
import { Card, EmptyState, PageHeader } from '../../components/account/Cards';
import { Container } from '../../components/ui/Container';
import { AccountLoading } from './AccountLoading';
import { ScheduleStrip } from '../../components/account/ScheduleStrip';
import { Notice } from '../../components/ui/Notice';

const frequencyOptions: ScheduleFrequency[] = ['daily', 'weekly', 'monthly'];
const profileOptions = ['full', 'web', 'infrastructure', 'php'] as const;

const frequencyTone: Record<ScheduleFrequency, string> = {
  daily: 'border-brand-200 bg-brand-50 text-brand-700 dark:border-brand-500/30 dark:bg-brand-500/10 dark:text-brand-300',
  weekly: 'border-amber-200 bg-amber-50 text-amber-700 dark:border-amber-500/30 dark:bg-amber-500/10 dark:text-amber-300',
  monthly:
    'border-emerald-200 bg-emerald-50 text-emerald-700 dark:border-emerald-500/30 dark:bg-emerald-500/10 dark:text-emerald-300',
};

const statusTone: Record<ScheduleStatus, string> = {
  active: 'text-emerald-700 dark:text-emerald-300',
  paused: 'text-amber-700 dark:text-amber-300',
  error: 'text-red-700 dark:text-red-300',
};

const inputClass =
  'h-9 w-full rounded-sm border border-line bg-surface px-3 text-[0.8125rem] text-ink outline-none transition focus:border-brand-400 focus:ring-2 focus:ring-brand-500/15';

export function SchedulesPage() {
  const { account } = useAccount();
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
    onError: (error: Error) => setCreateError(error.message ?? 'Could not create schedule.'),
  });

  const update = useMutation({
    mutationFn: ({
      id,
      payload,
    }: {
      id: number;
      payload: { status?: ScheduleStatus; frequency?: ScheduleFrequency };
    }) => api.accountScheduleUpdate(id, payload),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['account-schedules'] });
    },
  });

  const deleteSchedule = useMutation({
    mutationFn: (id: number) => api.accountScheduleDelete(id),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['account-schedules'] });
    },
    onError: (err: Error) => setCreateError(err.message ?? 'Could not delete schedule.'),
  });

  if (!account || !account.user) {
    return (
      <section className="py-6 sm:py-8">
        <Container>
          <AccountLoading label="Loading schedules" />
        </Container>
      </section>
    );
  }

  if (schedulesQuery.isLoading) return <AccountLoading label="Loading schedules" />;

  return (
    <div className="space-y-5">
      <PageHeader
        title="Scheduled scans"
        description="Recurring assessments that run through the same pipeline as manual scans."
      />

      {schedules.some((schedule) => schedule.status === 'active') ? (
        <Card className="p-5">
          <ScheduleStrip schedules={schedules} />
        </Card>
      ) : null}

      <Card>
        <form
          className="grid gap-3 border-b border-line p-4 sm:grid-cols-2 lg:grid-cols-3 2xl:grid-cols-[minmax(16rem,1fr)_9rem_11rem_7rem_auto] 2xl:items-end"
          onSubmit={(event) => {
            event.preventDefault();
            setCreateError(null);
            create.mutate();
          }}
        >
          <label className="block min-w-0 sm:col-span-2 lg:col-span-3 2xl:col-span-1">
            <span className="text-[0.78rem] font-semibold text-muted">Target</span>
            <input
              value={newTarget}
              onChange={(event) => setNewTarget(event.target.value)}
              placeholder="https://example.com/"
              required
              className={`${inputClass} mt-1`}
            />
          </label>
          <label className="block min-w-0">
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
          <label className="block min-w-0">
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
          <label className="block min-w-0">
            <span className="text-[0.78rem] font-semibold text-muted">Path</span>
            <input
              value={newPath}
              onChange={(event) => setNewPath(event.target.value)}
              placeholder="/"
              className={`${inputClass} mt-1`}
            />
          </label>
          <Button type="submit" size="md" disabled={create.isPending} className="self-end sm:col-span-2 lg:col-span-3 lg:justify-self-end 2xl:col-span-1">
            {create.isPending ? 'Creating…' : 'Schedule scan'}
          </Button>
        </form>
        {createError ? (
          <Notice tone="error" className="m-4">
            {createError}
          </Notice>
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
                          'rounded-sm border px-1.5 py-0.5 text-[0.62rem] font-bold uppercase tracking-[0.06em]',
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
                      Delete
                    </Button>
                  </div>
                </div>
              );
            })}
          </div>
        ) : (
          <EmptyState
            title="No schedules yet"
            body="Add a target above to have VulnCult re-test it automatically every day, week, or month."
          >
            <ButtonLink to="/account/new" variant="secondary" size="sm">
              Run a one-off assessment
            </ButtonLink>
          </EmptyState>
        )}
      </Card>

      <p className="text-[0.8125rem] leading-6 text-muted">
        Schedules run only while your subscription is active. Pausing keeps the schedule; resuming restarts the timer
        from that moment.
      </p>
    </div>
  );
}
