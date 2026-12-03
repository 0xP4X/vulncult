import { useEffect, useState } from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { api } from '../../lib/api';
import type { ComplianceRow } from '../../lib/types';
import { PageHeader } from '../../components/account/Cards';
import { Notice } from '../../components/ui/Notice';
import { Button } from '../../components/ui/Button';
import { useAccount } from './AccountLayout';
import { AccountLoading } from './AccountLoading';
import { ComplianceSetup } from './compliance/Setup';
import { AssetsPanel } from './compliance/AssetsPanel';
import { Matrix } from './compliance/Matrix';
import { RegisterEditor } from './compliance/RegisterEditor';
import { ProgrammeSettings } from './compliance/ProgrammeSettings';

/** Regulator Autopilot: framework coverage, verified sites and the institution's register. */
export function CompliancePage() {
  const { account } = useAccount();
  const queryClient = useQueryClient();
  const orgKey = account?.organization?.id ?? 'none';
  const programme = useQuery({ queryKey: ['compliance-programme', orgKey], queryFn: api.complianceProgramme });
  const orgId = programme.data?.organization_id ?? null;
  const hasProgramme = Boolean(programme.data?.programme);
  const matrix = useQuery({ queryKey: ['compliance-matrix', orgId], queryFn: api.complianceMatrix, enabled: hasProgramme });
  const assets = useQuery({ queryKey: ['compliance-assets', orgId], queryFn: api.complianceAssets, enabled: hasProgramme });
  const [editing, setEditing] = useState<ComplianceRow | null>(null);
  const [settingsOpen, setSettingsOpen] = useState(false);
  useEffect(() => {
    api.setComplianceOrg(orgId);
    return () => api.setComplianceOrg(null);
  }, [orgId]);

  if (!account || programme.isLoading) return <AccountLoading label="Loading compliance" />;
  if (programme.isError) {
    return (
      <div className="space-y-5">
        <PageHeader title="Compliance" description="Regulator Autopilot" />
        <Notice tone="error" action={<Button size="sm" variant="secondary" onClick={() => void programme.refetch()}>Retry</Button>}>
          {programme.error instanceof Error ? programme.error.message : 'Could not load the compliance programme.'}
        </Notice>
      </div>
    );
  }
  if (!account.organization) {
    return (
      <div className="space-y-5">
        <PageHeader title="Compliance" description="Regulator Autopilot" />
        <Notice tone="info">Create or join an organization first; compliance programmes belong to an organization.</Notice>
      </div>
    );
  }
  const role = programme.data?.role ?? 'viewer';
  const canManage = role === 'owner' || role === 'admin';
  const canEdit = canManage || role === 'member';
  const p = programme.data?.programme;
  const refresh = () => void queryClient.invalidateQueries({ predicate: (q) => String(q.queryKey[0]).startsWith('compliance-') });
  const stalled = (assets.data?.assets ?? []).filter((a) => a.schedule?.status === 'paused' || (!a.verified_at && a.verification_error));

  return (
    <div className="space-y-5">
      <PageHeader
        title="Compliance"
        description={
          p
            ? [account.organization.name, matrix.data?.framework.name, `Tier ${p.tier} (${p.institution_type})`].filter(Boolean).join(' · ')
            : 'Know what your framework requires, what VulnCult already proves, and what is still yours to record.'
        }
      />
      {!p ? (
        <ComplianceSetup canManage={canManage} onCreated={refresh} />
      ) : (
        <>
          {canManage && !settingsOpen ? (
            <div className="-mt-2 flex justify-end">
              <Button size="sm" variant="secondary" onClick={() => setSettingsOpen(true)}>
                Programme settings
              </Button>
            </div>
          ) : null}
          {settingsOpen ? <ProgrammeSettings programme={p} onSaved={refresh} onClose={() => setSettingsOpen(false)} /> : null}
          {stalled.length ? (
            <Notice tone="warning" title={`Scans stopped for ${stalled.map((a) => a.hostname).join(', ')}`}>
              {stalled[0].schedule?.last_error || stalled[0].verification_error || 'Ownership could not be confirmed.'} No new evidence is
              collected until ownership is confirmed again under Sites in scope, so their sections will fall overdue.
            </Notice>
          ) : null}
          <AssetsPanel canManage={canManage} orgId={orgId ?? 0} />
          {matrix.data ? (
            <Matrix matrix={matrix.data} onEdit={setEditing} />
          ) : matrix.isError ? (
            <Notice tone="error" action={<Button size="sm" variant="secondary" onClick={() => void matrix.refetch()}>Retry</Button>}>
              {matrix.error instanceof Error ? matrix.error.message : 'Could not load the coverage matrix.'}
            </Notice>
          ) : (
            <AccountLoading label="Loading coverage" />
          )}
          <p className="text-[0.72rem] leading-5 text-muted">
            VulnCult tests from the internet only. Requirements marked “Register” and the “Still needed” parts are the institution’s own record.
            Frequencies the framework has not yet set for your tier are shown as pending.
          </p>
        </>
      )}
      {editing ? <RegisterEditor row={editing} members={account.memberships} canEdit={canEdit} onClose={() => setEditing(null)} /> : null}
    </div>
  );
}

export default CompliancePage;
