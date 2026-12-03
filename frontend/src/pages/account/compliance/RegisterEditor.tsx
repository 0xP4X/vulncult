import { useState } from 'react';
import { useMutation, useQueryClient } from '@tanstack/react-query';
import { Link } from 'react-router-dom';
import { api } from '../../../lib/api';
import type { ComplianceRow, OrganizationMember, RegisterStatus } from '../../../lib/types';
import { formatDay } from '../../../lib/utils';
import { Button } from '../../../components/ui/Button';
import { Notice } from '../../../components/ui/Notice';
import { REGISTER_LABEL } from './Matrix';

const field =
  'mt-1 h-9 w-full rounded-sm border border-line bg-surface px-3 text-[0.82rem] text-ink outline-none transition focus:border-brand-400 focus:ring-2 focus:ring-brand-500/15 disabled:opacity-60';

/** Side panel for one directive section: what VulnCult proves, and the institution's own record. */
export function RegisterEditor({
  row,
  members,
  canEdit,
  onClose,
}: {
  row: ComplianceRow;
  members: OrganizationMember[];
  canEdit: boolean;
  onClose: () => void;
}) {
  const queryClient = useQueryClient();
  const [status, setStatus] = useState<RegisterStatus>(row.register_status);
  const [ownerId, setOwnerId] = useState(row.owner ? String(row.owner.id) : '');
  const [notes, setNotes] = useState(row.notes);
  const [reviewed, setReviewed] = useState(row.last_reviewed_on ?? '');
  const [approvedBy, setApprovedBy] = useState(row.approved_by);
  const [approvedOn, setApprovedOn] = useState(row.approved_on ?? '');
  const [approvalRef, setApprovalRef] = useState(row.approval_ref);
  const [error, setError] = useState('');
  const save = useMutation({
    mutationFn: () =>
      api.updateRegisterEntry(row.ref, {
        status,
        owner_id: ownerId ? Number(ownerId) : null,
        notes,
        last_reviewed_on: reviewed || null,
        approved_by: approvedBy,
        approved_on: approvedOn || null,
        approval_ref: approvalRef,
      }),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ['compliance-matrix'] });
      onClose();
    },
    onError: (err) => setError(err instanceof Error ? err.message : 'Could not save'),
  });

  return (
    <div className="fixed inset-0 z-50 flex justify-end bg-black/30" role="dialog" aria-modal="true" aria-labelledby="register-title" onClick={onClose}>
      <aside className="h-full w-full max-w-md overflow-y-auto border-l border-line bg-surface p-5 shadow-xl" onClick={(e) => e.stopPropagation()}>
        <div className="flex items-start justify-between gap-3">
          <div>
            <p className="font-mono text-[0.74rem] text-muted">§{row.ref} · {row.part}</p>
            <h2 id="register-title" className="mt-1 text-[1rem] font-semibold text-ink">{row.title}</h2>
          </div>
          <Button size="sm" variant="ghost" onClick={onClose}>Close</Button>
        </div>
        {row.summary ? <p className="mt-3 text-[0.8rem] leading-5 text-muted-strong">{row.summary}</p> : null}
        {row.coverage !== 'none' ? (
          <div className="mt-4 rounded-sm border border-line bg-surface-soft/50 p-3 text-[0.78rem]">
            <p className="font-semibold text-ink">What VulnCult proves</p>
            <p className="mt-1 text-muted">
              {row.last_evidence_run_id ? (
                <>Last evidence: <Link to={`/runs/${row.last_evidence_run_id}`} className="text-brand-600 hover:underline dark:text-brand-300">scan on {formatDay(row.last_evidence_at)}</Link>. </>
              ) : 'No qualifying scan yet. '}
              {row.frequency_days ? `Required every ${row.frequency_days} days for your tier.` : row.pending_annexure_h ? 'Frequency for your tier is set in Annexure H.' : ''}
            </p>
            {row.not_covered ? <p className="mt-1 text-muted"><span className="font-medium text-ink">Still needed from you:</span> {row.not_covered}</p> : null}
          </div>
        ) : null}
        {row.proportionality ? <Notice tone="info" className="mt-4">{row.proportionality}</Notice> : null}
        {error ? <Notice tone="error" className="mt-4">{error}</Notice> : null}
        <form
          className="mt-4 space-y-3"
          onSubmit={(e) => {
            e.preventDefault();
            save.mutate();
          }}
        >
          <fieldset disabled={!canEdit || save.isPending} className="space-y-3">
            <label className="block text-[0.78rem] font-medium text-ink">
              Status
              <select value={status} onChange={(e) => setStatus(e.target.value as RegisterStatus)} className={field}>
                {Object.entries(REGISTER_LABEL).map(([value, label]) => (
                  <option key={value} value={value}>{label}</option>
                ))}
              </select>
            </label>
            <label className="block text-[0.78rem] font-medium text-ink">
              Owner
              <select value={ownerId} onChange={(e) => setOwnerId(e.target.value)} className={field}>
                <option value="">Unassigned</option>
                {members.map((m) => (
                  <option key={m.userId} value={m.userId}>{m.user.name}</option>
                ))}
              </select>
            </label>
            <label className="block text-[0.78rem] font-medium text-ink">
              Notes and evidence references
              <textarea value={notes} onChange={(e) => setNotes(e.target.value)} rows={3} className={`${field} h-auto py-2`} />
            </label>
            <label className="block text-[0.78rem] font-medium text-ink">
              Last reviewed
              <input type="date" value={reviewed} onChange={(e) => setReviewed(e.target.value)} className={field} />
            </label>
            <p className="pt-1 text-[0.74rem] font-semibold uppercase tracking-[0.06em] text-muted">Committee approval</p>
            <div className="grid gap-3 sm:grid-cols-2">
              <label className="block text-[0.78rem] font-medium text-ink">
                Approved by
                <input value={approvedBy} onChange={(e) => setApprovedBy(e.target.value)} className={field} />
              </label>
              <label className="block text-[0.78rem] font-medium text-ink">
                Date
                <input type="date" value={approvedOn} onChange={(e) => setApprovedOn(e.target.value)} className={field} />
              </label>
            </div>
            <label className="block text-[0.78rem] font-medium text-ink">
              Minute reference
              <input value={approvalRef} onChange={(e) => setApprovalRef(e.target.value)} className={field} />
            </label>
          </fieldset>
          {canEdit ? (
            <Button type="submit" disabled={save.isPending}>{save.isPending ? 'Saving…' : 'Save'}</Button>
          ) : (
            <p className="text-[0.76rem] text-muted">Viewers can read but not edit the register.</p>
          )}
        </form>
      </aside>
    </div>
  );
}
