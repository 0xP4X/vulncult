import { useState } from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { api } from '../../lib/api';
import type { ComplianceRow } from '../../lib/types';
import { PageHeader } from '../../components/account/Cards';
import { Notice } from '../../components/ui/Notice';
import { useAccount } from './AccountLayout';
import { AccountLoading } from './AccountLoading';
import { ComplianceSetup } from './compliance/Setup';
import { AssetsPanel } from './compliance/AssetsPanel';
import { Matrix } from './compliance/Matrix';
import { RegisterEditor } from './compliance/RegisterEditor';

/** Regulator Autopilot: directive coverage, verified sites and the institution's register. */
export function CompliancePage() {
  const { account } = useAccount();
  const queryClient = useQueryClient();
  const programme = useQuery({ queryKey: ['compliance-programme'], queryFn: api.complianceProgramme });
  const hasProgramme = Boolean(programme.data?.programme);
  const matrix = useQuery({ queryKey: ['compliance-matrix'], queryFn: api.complianceMatrix, enabled: hasProgramme });
  const [editing, setEditing] = useState<ComplianceRow | null>(null);

  if (!account || programme.isLoading) return <AccountLoading label="Loading compliance" />;
  if (!account.organization) {
    return (
      <div className="space-y-5">
        <PageHeader title="Compliance" description="Regulator Autopilot for Bank of Ghana CISD 2026." />
        <Notice tone="info">Create or join an organization first; compliance programmes belong to an organization.</Notice>
      </div>
    );
  }
  const role = programme.data?.role ?? 'viewer';
  const canManage = role === 'owner' || role === 'admin';
  const canEdit = canManage || role === 'member';
  const p = programme.data?.programme;

  return (
    <div className="space-y-5">
      <PageHeader
        title="Compliance"
        description={
          p
            ? `${account.organization.name} · Bank of Ghana CISD 2026 · Tier ${p.tier} (${p.institution_type})`
            : 'Know what the directive requires, what VulnCult already proves, and what is still yours to record.'
        }
      />
      {!p ? (
        <ComplianceSetup canManage={canManage} onCreated={() => void queryClient.invalidateQueries({ queryKey: ['compliance-programme'] })} />
      ) : (
        <>
          <AssetsPanel canManage={canManage} />
          {matrix.data ? <Matrix matrix={matrix.data} onEdit={setEditing} /> : <AccountLoading label="Loading coverage" />}
          <p className="text-[0.72rem] leading-5 text-muted">
            VulnCult tests from the internet only. Sections marked “Register” and the “Still needed” parts are the institution’s own record.
            Frequencies set only in Annexure H are shown as pending until transcribed.
          </p>
        </>
      )}
      {editing ? <RegisterEditor row={editing} members={account.memberships} canEdit={canEdit} onClose={() => setEditing(null)} /> : null}
    </div>
  );
}

export default CompliancePage;
