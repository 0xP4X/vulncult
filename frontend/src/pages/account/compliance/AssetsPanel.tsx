import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { api } from '../../../lib/api';
import type { ComplianceAsset } from '../../../lib/types';
import { cn, formatRelative } from '../../../lib/utils';
import { Button } from '../../../components/ui/Button';
import { Card, CardHeader } from '../../../components/account/Cards';
import { CopyButton } from '../../../components/ui/CopyButton';
import { Notice } from '../../../components/ui/Notice';

const field =
  'h-9 min-w-0 flex-1 rounded-sm border border-line bg-surface px-3 text-[0.82rem] text-ink outline-none transition focus:border-brand-400 focus:ring-2 focus:ring-brand-500/15';

/** The institution's internet-facing sites: ownership proof and monthly scans. */
export function AssetsPanel({ canManage, orgId }: { canManage: boolean; orgId: number }) {
  const queryClient = useQueryClient();
  const assets = useQuery({ queryKey: ['compliance-assets', orgId], queryFn: api.complianceAssets });
  const [target, setTarget] = useState('');
  const [error, setError] = useState('');
  const refresh = () => {
    void queryClient.invalidateQueries({ queryKey: ['compliance-assets'] });
    void queryClient.invalidateQueries({ queryKey: ['compliance-matrix'] });
  };
  const add = useMutation({
    mutationFn: () => api.addComplianceAsset(target.trim()),
    onSuccess: () => {
      setTarget('');
      setError('');
      refresh();
    },
    onError: (err) => setError(err instanceof Error ? err.message : 'Could not add the site'),
  });
  const list = assets.data?.assets ?? [];

  return (
    <Card>
      <CardHeader
        title="Sites in scope"
        description="Prove you own each site, then VulnCult assesses it every month. Ownership is checked again before each scan."
        icon="Globe"
      />
      {error ? <Notice tone="error" className="mx-5 mt-4">{error}</Notice> : null}
      {list.length ? (
        <ul className="divide-y divide-line">
          {list.map((asset) => (
            <AssetRow key={asset.id} asset={asset} canManage={canManage} onChange={refresh} />
          ))}
        </ul>
      ) : (
        <p className="px-5 py-4 text-[0.8rem] text-muted">No sites yet. Add your main website, online banking and API addresses.</p>
      )}
      {canManage ? (
        <form
          className="flex flex-wrap gap-2 border-t border-line px-5 py-4"
          onSubmit={(e) => {
            e.preventDefault();
            if (target.trim()) add.mutate();
          }}
        >
          <input value={target} onChange={(e) => setTarget(e.target.value)} placeholder="https://www.yourbank.com" className={field} aria-label="Site address" />
          <Button type="submit" size="sm" disabled={add.isPending || !target.trim()}>
            {add.isPending ? 'Adding…' : 'Add site'}
          </Button>
        </form>
      ) : null}
    </Card>
  );
}

function AssetRow({ asset, canManage, onChange }: { asset: ComplianceAsset; canManage: boolean; onChange: () => void }) {
  const [open, setOpen] = useState(!asset.verified_at);
  const [message, setMessage] = useState('');
  const verify = useMutation({
    mutationFn: () => api.verifyComplianceAsset(asset.id),
    onSuccess: (res) => {
      setMessage(res.result.ok ? '' : res.result.detail);
      if (res.result.ok) setOpen(false);
      onChange();
    },
    onError: (err) => setMessage(err instanceof Error ? err.message : 'Check failed'),
  });
  const remove = useMutation({
    mutationFn: () => api.removeComplianceAsset(asset.id),
    onSuccess: onChange,
    onError: (err) => setMessage(err instanceof Error ? err.message : 'Could not remove the site'),
  });
  const verified = Boolean(asset.verified_at);
  const paused = asset.schedule?.status === 'paused';

  return (
    <li className="px-5 py-3.5">
      <div className="flex flex-wrap items-center gap-3">
        <span
          className={cn('size-2 shrink-0 rounded-full', verified && !paused ? 'bg-[var(--status-pass)]' : 'bg-[var(--severity-medium)]')}
          aria-hidden="true"
        />
        <div className="min-w-0 flex-1">
          <p className="truncate font-mono text-[0.84rem] text-ink">{asset.hostname}</p>
          <p className="text-[0.74rem] text-muted">
            {verified
              ? paused
                ? `Scans paused: ${asset.schedule?.last_error || 'ownership check failed'}`
                : `Verified by ${asset.verification_method === 'dns' ? 'DNS record' : 'file'} · next scan ${asset.schedule ? formatRelative(asset.schedule.next_run_at) : 'not scheduled'}`
              : asset.verification_error || 'Ownership not verified yet'}
          </p>
        </div>
        {canManage ? (
          <div className="flex basis-full items-center gap-1 pl-5 sm:basis-auto sm:pl-0">
            <Button size="sm" variant="secondary" disabled={verify.isPending} onClick={() => verify.mutate()}>
              {verify.isPending ? 'Checking…' : verified ? 'Re-check' : 'Check now'}
            </Button>
            <Button size="sm" variant="ghost" onClick={() => setOpen((v) => !v)}>
              {open ? 'Hide steps' : 'Steps'}
            </Button>
            <Button
              size="sm"
              variant="ghost"
              disabled={remove.isPending}
              onClick={() => {
                if (window.confirm(`Remove ${asset.hostname} from the programme? Its monthly scans stop.`)) remove.mutate();
              }}
            >
              Remove
            </Button>
          </div>
        ) : null}
      </div>
      {message && message !== asset.verification_error ? <p className="mt-2 text-[0.76rem] text-[var(--severity-critical)]">{message}</p> : null}
      {open && canManage ? (
        <div className="mt-3 grid gap-3 rounded-sm border border-line bg-surface-soft/50 p-3 text-[0.78rem] lg:grid-cols-2">
          {asset.instructions.dns_allowed ? (
            <div className="min-w-0">
              <p className="font-semibold text-ink">Option A: DNS record</p>
              <p className="mt-1 text-muted">Add a TXT record at your DNS provider:</p>
              <Field label="Name" value={asset.instructions.dns.name} />
              <Field label="Value" value={asset.instructions.dns.value} />
            </div>
          ) : null}
          <div className="min-w-0">
            <p className="font-semibold text-ink">{asset.instructions.dns_allowed ? 'Option B: file' : 'Upload a file'}</p>
            <p className="mt-1 text-muted">Serve a plain-text file containing only the token:</p>
            <Field label="URL" value={asset.instructions.file.url} />
            <Field label="Content" value={asset.instructions.file.content} />
          </div>
        </div>
      ) : null}
    </li>
  );
}

function Field({ label, value }: { label: string; value: string }) {
  return (
    <div className="mt-2 flex min-w-0 items-center gap-2">
      <span className="w-14 shrink-0 text-muted">{label}</span>
      <code className="min-w-0 flex-1 truncate rounded-sm bg-surface px-2 py-1 font-mono text-[0.74rem] text-ink ring-1 ring-line">{value}</code>
      <CopyButton text={value} label="Copy" />
    </div>
  );
}
