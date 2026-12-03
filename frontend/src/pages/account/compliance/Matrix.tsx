import { useMemo, useState } from 'react';
import { Link } from 'react-router-dom';
import type { AutomatedStatus, ComplianceMatrix, ComplianceRow, CoverageLevel, RegisterStatus } from '../../../lib/types';
import { cn, formatDay } from '../../../lib/utils';
import { Card } from '../../../components/account/Cards';

type Filter = 'all' | 'action' | 'vulncult' | 'register';

export const REGISTER_LABEL: Record<RegisterStatus, string> = {
  not_started: 'Not started',
  in_progress: 'In progress',
  implemented: 'Implemented',
  not_applicable: 'Not applicable',
  exempt_proportionality: 'Exempt',
};

const AUTO_LABEL: Record<AutomatedStatus, string> = {
  current: 'Current',
  due_soon: 'Due soon',
  overdue: 'Overdue',
  no_evidence: 'No scan yet',
  not_scheduled: 'Frequency pending',
};

const AUTO_TONE: Record<AutomatedStatus, string> = {
  current: 'text-[var(--status-pass)]',
  due_soon: 'text-[var(--severity-medium)]',
  overdue: 'text-[var(--severity-critical)]',
  no_evidence: 'text-[var(--severity-high)]',
  not_scheduled: 'text-muted',
};

const COVERAGE_LABEL: Record<CoverageLevel, string> = { automated: 'VulnCult', partial: 'Partly VulnCult', none: 'Register' };

function autoLabel(row: ComplianceRow) {
  if (row.automated_status === 'not_scheduled' && !row.frequency_pending) return 'Evidence on file';
  return AUTO_LABEL[row.automated_status!];
}

function needsAction(row: ComplianceRow) {
  if (row.automated_status && ['overdue', 'no_evidence', 'due_soon'].includes(row.automated_status)) return true;
  return ['not_started', 'in_progress'].includes(row.register_status);
}

/** Every framework requirement with what VulnCult proves and what the institution records. */
export function Matrix({ matrix, onEdit }: { matrix: ComplianceMatrix; onEdit: (row: ComplianceRow) => void }) {
  const [filter, setFilter] = useState<Filter>('action');
  const rows = useMemo(
    () =>
      matrix.rows.filter((row) =>
        filter === 'all' ? true : filter === 'action' ? needsAction(row) : filter === 'vulncult' ? row.coverage !== 'none' : row.coverage === 'none',
      ),
    [matrix.rows, filter],
  );
  const parts = useMemo(() => {
    const grouped = new Map<string, ComplianceRow[]>();
    for (const row of rows) grouped.set(row.part, [...(grouped.get(row.part) ?? []), row]);
    return [...grouped.entries()];
  }, [rows]);
  const s = matrix.summary;
  const implemented = (s.register.implemented ?? 0) + (s.register.not_applicable ?? 0) + (s.register.exempt_proportionality ?? 0);

  return (
    <Card>
      <div className="grid grid-cols-2 gap-px border-b border-line bg-line sm:grid-cols-4">
        <Stat label="Sections" value={s.total} detail={`Tier ${matrix.tier}`} />
        <Stat label="Tested by VulnCult" value={s.automated_or_partial} detail={`${s.current} current`} />
        <Stat label="Overdue or missing" value={s.overdue + s.no_evidence} detail={`${s.due_soon} due within 7 days`} tone={s.overdue + s.no_evidence ? 'bad' : 'ok'} />
        <Stat label="Register done" value={`${implemented}/${s.total}`} detail="Implemented, N/A or exempt" />
      </div>
      <div className="flex flex-wrap gap-1.5 px-5 py-3" role="tablist" aria-label="Filter sections">
        {(
          [
            ['action', 'Needs action'],
            ['vulncult', 'Tested by VulnCult'],
            ['register', 'Register'],
            ['all', 'All'],
          ] as [Filter, string][]
        ).map(([key, label]) => (
          <button
            key={key}
            type="button"
            role="tab"
            aria-selected={filter === key}
            onClick={() => setFilter(key)}
            className={cn(
              'rounded-full border px-3 py-1 text-[0.76rem] font-medium transition',
              filter === key ? 'border-brand-500 bg-brand-50 text-brand-700 dark:bg-brand-400/15 dark:text-brand-200' : 'border-line text-muted hover:text-ink',
            )}
          >
            {label}
          </button>
        ))}
        <span className="ml-auto self-center text-[0.72rem] text-muted">
          {matrix.framework.name} {matrix.framework.version}
        </span>
      </div>
      <div className="overflow-x-auto">
        <table className="w-full min-w-[720px] text-left text-[0.8rem]">
          <thead className="border-y border-line bg-surface-soft/60 text-[0.72rem] text-muted">
            <tr>
              <th className="w-14 px-5 py-2 font-medium">Ref</th>
              <th className="px-2 py-2 font-medium">Requirement</th>
              <th className="px-2 py-2 font-medium">Covered by</th>
              <th className="px-2 py-2 font-medium">Status</th>
              <th className="px-2 py-2 font-medium">Evidence</th>
              <th className="px-5 py-2 font-medium">Next due</th>
            </tr>
          </thead>
          {parts.map(([part, partRows]) => (
            <tbody key={part}>
              <tr>
                <td colSpan={6} className="bg-surface px-5 pb-1 pt-4 text-[0.7rem] font-semibold uppercase tracking-[0.06em] text-muted">
                  {part}
                </td>
              </tr>
              {partRows.map((row) => (
                <tr
                  key={row.ref}
                  className="cursor-pointer border-b border-line align-top transition hover:bg-surface-soft/60"
                  onClick={() => onEdit(row)}
                >
                  <td className="px-5 py-2.5 font-mono text-[0.76rem] text-muted">{row.ref}</td>
                  <td className="px-2 py-2.5">
                    <p className="font-medium text-ink">{row.title}</p>
                    {row.coverage === 'partial' ? <p className="mt-0.5 text-[0.72rem] text-muted">Still needed: {row.not_covered}</p> : null}
                  </td>
                  <td className="whitespace-nowrap px-2 py-2.5 text-[0.74rem] text-muted-strong">{COVERAGE_LABEL[row.coverage]}</td>
                  <td className="whitespace-nowrap px-2 py-2.5 text-[0.76rem]">
                    {row.automated_status ? <p className={cn('font-semibold', AUTO_TONE[row.automated_status])}>{autoLabel(row)}</p> : null}
                    {row.coverage !== 'automated' ? <p className="text-muted">{REGISTER_LABEL[row.register_status]}</p> : null}
                  </td>
                  <td className="whitespace-nowrap px-2 py-2.5 text-[0.74rem]">
                    {row.last_evidence_run_id ? (
                      <Link to={`/runs/${row.last_evidence_run_id}`} onClick={(e) => e.stopPropagation()} className="text-brand-600 hover:underline dark:text-brand-300">
                        Scan {formatDay(row.last_evidence_at)}
                      </Link>
                    ) : row.approved_on ? (
                      <span className="text-muted">Approved {formatDay(row.approved_on)}</span>
                    ) : (
                      <span className="text-muted">—</span>
                    )}
                  </td>
                  <td className="whitespace-nowrap px-5 py-2.5 text-[0.74rem] text-muted">{row.next_due ? formatDay(row.next_due) : row.frequency_pending ? 'Pending' : '—'}</td>
                </tr>
              ))}
            </tbody>
          ))}
        </table>
        {!rows.length ? <p className="px-5 py-6 text-center text-[0.8rem] text-muted">Nothing here. Try another filter.</p> : null}
      </div>
    </Card>
  );
}

function Stat({ label, value, detail, tone }: { label: string; value: number | string; detail: string; tone?: 'ok' | 'bad' }) {
  return (
    <div className="bg-surface px-5 py-3">
      <p className="text-[0.72rem] text-muted">{label}</p>
      <p className={cn('mt-0.5 text-[1.25rem] font-semibold tabular-nums', tone === 'bad' ? 'text-[var(--severity-critical)]' : 'text-ink')}>{value}</p>
      <p className="text-[0.7rem] text-muted">{detail}</p>
    </div>
  );
}
