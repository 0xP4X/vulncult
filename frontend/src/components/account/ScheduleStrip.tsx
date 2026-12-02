import type { ScanSchedule as FullSchedule } from '../../lib/types';

type ScanSchedule = Pick<FullSchedule, 'id' | 'target' | 'frequency' | 'status' | 'next_run_at'>;
import { cn } from '../../lib/utils';

const DAY = 86_400_000;

function startOfDay(d: Date) {
  return new Date(d.getFullYear(), d.getMonth(), d.getDate());
}

/** Upcoming run times inside [from, from + days). */
function upcomingRuns(schedule: ScanSchedule, from: Date, days: number) {
  if (schedule.status !== 'active' || !schedule.next_run_at) return [];
  const end = from.getTime() + days * DAY;
  const runs: Date[] = [];
  let next = new Date(schedule.next_run_at);
  for (let guard = 0; guard < 40 && next.getTime() < end; guard++) {
    if (next.getTime() >= from.getTime()) runs.push(next);
    const following = new Date(next);
    if (schedule.frequency === 'daily') following.setDate(following.getDate() + 1);
    else if (schedule.frequency === 'weekly') following.setDate(following.getDate() + 7);
    else following.setMonth(following.getMonth() + 1);
    next = following;
  }
  return runs;
}

/**
 * The next fortnight at a glance: one column per day, one dot per scheduled
 * run, today marked. Built from each schedule's next run and frequency.
 */
export function ScheduleStrip({ schedules, days = 14 }: { schedules: ScanSchedule[]; days?: number }) {
  const today = startOfDay(new Date());
  const columns = Array.from({ length: days }, (_, i) => new Date(today.getTime() + i * DAY));
  const perDay = columns.map(() => [] as ScanSchedule[]);
  for (const schedule of schedules) {
    for (const run of upcomingRuns(schedule, today, days)) {
      const index = Math.floor((startOfDay(run).getTime() - today.getTime()) / DAY);
      if (index >= 0 && index < days) perDay[index].push(schedule);
    }
  }
  const total = perDay.reduce((sum, list) => sum + list.length, 0);
  const weekday = new Intl.DateTimeFormat('en-GB', { weekday: 'narrow' });

  return (
    <div>
      <div className="flex items-baseline justify-between gap-3">
        <p className="text-[0.85rem] font-semibold text-ink">Next {days} days</p>
        <p className="text-[0.75rem] text-muted">
          {total} {total === 1 ? 'run' : 'runs'} planned
        </p>
      </div>
      <ol className="mt-3 grid gap-1" style={{ gridTemplateColumns: `repeat(${days}, minmax(0, 1fr))` }}>
        {columns.map((date, i) => {
          const runs = perDay[i];
          const isToday = i === 0;
          return (
            <li
              key={date.toISOString()}
              className={cn(
                'flex min-h-[4.5rem] flex-col items-center rounded-sm border px-0.5 py-1.5',
                isToday ? 'border-brand-300 bg-brand-50/60 dark:border-brand-500/40 dark:bg-brand-500/[0.07]' : 'border-line bg-surface',
              )}
              title={runs.length ? runs.map((r) => r.target).join('\n') : undefined}
            >
              <span className="text-[0.62rem] font-medium text-muted">{weekday.format(date)}</span>
              <span className={cn('text-[0.75rem] font-semibold tabular-nums', isToday ? 'text-brand-700 dark:text-brand-300' : 'text-ink')}>
                {date.getDate()}
              </span>
              <span className="mt-auto flex flex-col items-center gap-0.5 pt-1" aria-hidden="true">
                {runs.slice(0, 3).map((run, k) => (
                  <span key={`${run.id}-${k}`} className="size-1.5 rounded-full bg-brand-500" />
                ))}
                {runs.length > 3 ? <span className="text-[0.58rem] text-muted">+{runs.length - 3}</span> : null}
              </span>
              <span className="sr-only">
                {date.toDateString()}: {runs.length ? runs.map((r) => r.target).join(', ') : 'no runs'}
              </span>
            </li>
          );
        })}
      </ol>
    </div>
  );
}
