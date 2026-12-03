import { useState } from 'react';
import { useMutation, useQuery } from '@tanstack/react-query';
import { api } from '../../../lib/api';
import type { ComplianceProgramme } from '../../../lib/types';
import { Button } from '../../../components/ui/Button';
import { Card } from '../../../components/account/Cards';
import { Notice } from '../../../components/ui/Notice';

const field =
  'h-9 w-full rounded-sm border border-line bg-surface px-3 text-[0.82rem] text-ink outline-none transition focus:border-brand-400 focus:ring-2 focus:ring-brand-500/15';

/** Owners and admins change the tier (due dates follow at once) and the institution details. */
export function ProgrammeSettings({ programme, onSaved, onClose }: { programme: ComplianceProgramme; onSaved: () => void; onClose: () => void }) {
  const frameworks = useQuery({ queryKey: ['compliance-frameworks'], queryFn: api.complianceFrameworks });
  const tiers = frameworks.data?.frameworks.find((f) => f.id === programme.framework)?.tiers ?? {};
  const [tier, setTier] = useState(programme.tier);
  const [institution, setInstitution] = useState(programme.institution_type);
  const [provider, setProvider] = useState(programme.provider_name);
  const [licence, setLicence] = useState(programme.provider_licence_no);
  const [error, setError] = useState('');
  const save = useMutation({
    mutationFn: () =>
      api.updateComplianceProgramme({ tier, institution_type: institution.trim(), provider_name: provider.trim(), provider_licence_no: licence.trim() }),
    onSuccess: () => {
      onSaved();
      onClose();
    },
    onError: (err) => setError(err instanceof Error ? err.message : 'Could not save'),
  });

  return (
    <Card className="p-5">
      <div className="flex items-start justify-between gap-3">
        <div>
          <h2 className="text-[0.95rem] font-semibold text-ink">Programme settings</h2>
          <p className="mt-0.5 text-[0.78rem] text-muted">Changing the tier recalculates every due date immediately.</p>
        </div>
        <Button size="sm" variant="ghost" onClick={onClose}>
          Close
        </Button>
      </div>
      {error ? <Notice tone="error" className="mt-3">{error}</Notice> : null}
      <div className="mt-4 grid gap-3 sm:grid-cols-2">
        <label className="block">
          <span className="text-[0.76rem] font-medium text-ink">Tier</span>
          <select value={tier} onChange={(e) => setTier(Number(e.target.value))} className={`${field} mt-1`}>
            {Object.entries(tiers).map(([value, label]) => (
              <option key={value} value={value}>
                Tier {value}: {label}
              </option>
            ))}
          </select>
        </label>
        <label className="block">
          <span className="text-[0.76rem] font-medium text-ink">Institution type</span>
          <input value={institution} onChange={(e) => setInstitution(e.target.value)} maxLength={64} className={`${field} mt-1`} />
        </label>
        <label className="block">
          <span className="text-[0.76rem] font-medium text-ink">Assessment provider (shown on examiner packs)</span>
          <input value={provider} onChange={(e) => setProvider(e.target.value)} maxLength={200} className={`${field} mt-1`} />
        </label>
        <label className="block">
          <span className="text-[0.76rem] font-medium text-ink">Provider licence number</span>
          <input value={licence} onChange={(e) => setLicence(e.target.value)} maxLength={64} className={`${field} mt-1`} />
        </label>
      </div>
      <Button className="mt-4" size="sm" disabled={save.isPending || institution.trim().length < 2} onClick={() => save.mutate()}>
        {save.isPending ? 'Saving…' : 'Save settings'}
      </Button>
    </Card>
  );
}
