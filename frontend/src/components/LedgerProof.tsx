import { useState } from 'react';
import { useMutation, useQueryClient } from '@tanstack/react-query';
import { SealCheck, ShareNetwork, DownloadSimple, LinkBreak } from '@phosphor-icons/react';
import { api } from '../lib/api';
import type { LedgerInfo } from '../lib/types';
import { downloadJson, formatDate } from '../lib/utils';
import { Button } from './ui/Button';
import { CopyButton } from './ui/CopyButton';

/**
 * The report's entry in the VulnCult security ledger: proof that this result
 * was recorded at a point in time and has not been changed since.
 */
export function LedgerProof({
  runId,
  ledger,
  fullReport = false,
}: {
  runId: string;
  ledger: LedgerInfo;
  /** The signed report is the full report, so it is offered only with full-report access. */
  fullReport?: boolean;
}) {
  const queryClient = useQueryClient();
  const [error, setError] = useState('');
  const refresh = () => queryClient.invalidateQueries({ queryKey: ['run', runId] });

  const share = useMutation({
    mutationFn: () => api.shareRunProof(runId),
    onSuccess: () => {
      setError('');
      void refresh();
    },
    onError: (err) => setError(err instanceof Error ? err.message : 'Could not create the proof link'),
  });
  const withdraw = useMutation({
    mutationFn: () => api.withdrawRunProof(runId),
    onSuccess: () => void refresh(),
    onError: (err) => setError(err instanceof Error ? err.message : 'Could not withdraw the link'),
  });
  const receipt = useMutation({
    mutationFn: () => api.runLedger(runId),
    onSuccess: (data) => {
      if (data.receipt) downloadJson(data.receipt, `vulncult-receipt-${ledger.seq}.json`);
    },
  });

  return (
    <section className="mt-5 overflow-hidden rounded-md border border-line bg-surface shadow-card" aria-labelledby="ledger-title">
      <div className="flex flex-wrap items-start gap-4 px-5 py-4 sm:px-7">
        <span className="flex size-10 shrink-0 items-center justify-center rounded-md bg-[color-mix(in_srgb,var(--status-pass)_14%,transparent)] text-[var(--status-pass)]">
          <SealCheck size={22} weight="duotone" aria-hidden="true" />
        </span>
        <div className="min-w-0 flex-1">
          <h2 id="ledger-title" className="text-[0.92rem] font-semibold text-ink">
            Signed in the VulnCult security ledger
          </h2>
          <p className="mt-0.5 max-w-2xl text-[0.78rem] leading-5 text-muted">
            Entry #{ledger.seq}, recorded {formatDate(ledger.recorded_at)}. This result is signed and chained to every
            earlier entry, so it can't be changed or backdated without detection.{' '}
            {ledger.checkpointed ? 'It is covered by a published checkpoint.' : 'It will be covered by the next daily checkpoint.'}
          </p>
          <p className="mt-2 flex flex-wrap items-center gap-2 text-[0.72rem] text-muted">
            <span>Fingerprint</span>
            <code className="max-w-full truncate rounded-sm bg-surface-soft px-1.5 py-0.5 font-mono text-[0.7rem] text-ink" title={ledger.entry_hash}>
              {ledger.entry_hash.slice(0, 16)}…{ledger.entry_hash.slice(-8)}
            </code>
            <CopyButton text={ledger.entry_hash} label="Copy" />
          </p>
        </div>
      </div>

      <div className="flex flex-wrap items-center gap-2 border-t border-line bg-surface-soft/50 px-5 py-3 sm:px-7">
        {ledger.shared && ledger.verify_url ? (
          <>
            <span className="text-[0.76rem] font-medium text-ink">Public proof link:</span>
            <code className="min-w-0 flex-1 basis-56 truncate rounded-sm bg-surface px-2 py-1 font-mono text-[0.72rem] text-ink ring-1 ring-line">
              {ledger.verify_url}
            </code>
            <CopyButton text={ledger.verify_url} label="Copy link" />
            {ledger.can_share ? (
              <Button size="sm" variant="ghost" disabled={withdraw.isPending} onClick={() => withdraw.mutate()}>
                <LinkBreak size={15} aria-hidden="true" />
                Withdraw
              </Button>
            ) : null}
          </>
        ) : ledger.can_share ? (
          <Button size="sm" disabled={share.isPending} onClick={() => share.mutate()}>
            <ShareNetwork size={15} aria-hidden="true" />
            {share.isPending ? 'Creating link…' : 'Share proof'}
          </Button>
        ) : (
          <span className="text-[0.76rem] text-muted">Only the person who ran this assessment can share its proof.</span>
        )}
        <Button size="sm" variant="secondary" disabled={receipt.isPending} onClick={() => receipt.mutate()}>
          <DownloadSimple size={15} aria-hidden="true" />
          Receipt
        </Button>
        {fullReport ? (
          <a
            href={`/api/runs/${encodeURIComponent(runId)}/signed-report`}
            className="inline-flex h-8 items-center gap-1.5 rounded-sm px-2.5 text-[0.78rem] font-medium text-brand-600 hover:underline dark:text-brand-400"
          >
            Signed report (JSON)
          </a>
        ) : null}
        <span className="ml-auto hidden text-[0.7rem] text-muted lg:inline">
          Anyone with the link sees the host, date, risk and check results. Never the full evidence.
        </span>
      </div>
      {error ? <p className="border-t border-line px-5 py-2 text-[0.76rem] text-[var(--severity-critical)] sm:px-7">{error}</p> : null}
    </section>
  );
}
