import { useQuery } from '@tanstack/react-query';
import { useParams } from 'react-router-dom';
import { CheckCircle, Clock, SealCheck, SealWarning, XCircle } from '@phosphor-icons/react';
import { api } from '../lib/api';
import { cn, downloadJson, formatDate } from '../lib/utils';
import { Container } from '../components/ui/Container';
import { Button, ButtonLink } from '../components/ui/Button';
import { CopyButton } from '../components/ui/CopyButton';
import { RiskBadge } from '../components/ui/Badge';
import type { Severity } from '../lib/types';

const SEVERITIES: Severity[] = ['critical', 'high', 'medium', 'low', 'info'];

/** Public page that proves a shared assessment result is genuine and unchanged. */
export function VerifyPage() {
  const { token = '' } = useParams();
  const query = useQuery({
    queryKey: ['ledger-receipt', token],
    queryFn: () => api.ledgerReceipt(token),
    enabled: Boolean(token),
    retry: false,
  });

  if (query.isLoading) {
    return (
      <Shell>
        <div className="rounded-md border border-line bg-surface px-6 py-16 text-center text-[0.85rem] text-muted shadow-card">
          Checking the signature and the ledger…
        </div>
      </Shell>
    );
  }
  if (query.isError || !query.data) {
    return (
      <Shell>
        <div className="rounded-md border border-line bg-surface px-6 py-14 text-center shadow-card">
          <SealWarning size={34} className="mx-auto text-[var(--severity-medium)]" aria-hidden="true" />
          <h1 className="mt-3 text-[1.25rem] font-semibold text-ink">This proof link isn't valid</h1>
          <p className="mx-auto mt-2 max-w-md text-[0.85rem] leading-6 text-muted">
            It may have been withdrawn by the organization that shared it, or mistyped. Ask them for a new link.
          </p>
        </div>
      </Shell>
    );
  }

  const { receipt, verification } = query.data;
  const s = verification.statement;
  const checks = s ? Object.entries(s.result.checks) : [];
  const failing = checks.filter(([, [status]]) => status === 'fail' || status === 'confirmed');
  const warning = checks.filter(([, [status]]) => status === 'warn');
  const passing = checks.filter(([, [status]]) => status === 'pass');

  return (
    <Shell>
      <div className="overflow-hidden rounded-md border border-line bg-surface shadow-card">
        {/* Verdict */}
        <div
          className={cn(
            'flex flex-wrap items-center gap-4 px-5 py-5 sm:px-7',
            verification.valid
              ? 'bg-[color-mix(in_srgb,var(--status-pass)_9%,var(--surface))]'
              : 'bg-[color-mix(in_srgb,var(--severity-critical)_9%,var(--surface))]',
          )}
        >
          {verification.valid ? (
            <SealCheck size={40} weight="duotone" className="text-[var(--status-pass)]" aria-hidden="true" />
          ) : (
            <SealWarning size={40} weight="duotone" className="text-[var(--severity-critical)]" aria-hidden="true" />
          )}
          <div className="min-w-0 flex-1">
            <h1 className="text-[1.2rem] font-semibold text-ink">
              {verification.valid ? 'Verified: genuine and unchanged' : 'Not verified'}
            </h1>
            <p className="mt-0.5 text-[0.82rem] leading-5 text-muted-strong">
              {verification.valid
                ? 'This assessment result was signed by VulnCult when it was recorded and has not been altered since.'
                : 'One or more checks below failed. Do not rely on this result.'}
            </p>
          </div>
        </div>

        {/* What was attested */}
        {s ? (
          <div className="grid gap-6 border-t border-line px-5 py-5 sm:px-7 md:grid-cols-[minmax(0,1fr)_16rem]">
            <div className="min-w-0">
              <p className="text-[0.72rem] font-semibold uppercase tracking-[0.06em] text-muted">Assessment</p>
              <div className="mt-2 flex flex-wrap items-center gap-2">
                <span className="truncate font-mono text-[1.05rem] font-semibold text-ink">{s.host}</span>
                <RiskBadge risk={(s.result.risk as Severity) || 'info'} />
              </div>
              <dl className="mt-3 grid gap-x-6 gap-y-2 text-[0.8rem] sm:grid-cols-2">
                <Fact label="Scanned">{formatDate(s.scanned_at)}</Fact>
                <Fact label="Recorded in ledger">{verification.recorded_at ? formatDate(verification.recorded_at) : '—'}</Fact>
                <Fact label="Assessment">{s.profile === 'full' ? 'Full assessment' : s.profile}</Fact>
                <Fact label="Checks run">{checks.length}</Fact>
              </dl>
              <ul className="mt-4 grid grid-cols-5 gap-1.5" aria-label="Results by severity">
                {SEVERITIES.map((sev) => (
                  <li key={sev} className="rounded-sm border border-line px-2 py-1.5">
                    <p className="text-[0.66rem] capitalize text-muted">{sev}</p>
                    <p className="text-[0.95rem] font-semibold tabular-nums text-ink">{s.result.severity_counts[sev] ?? 0}</p>
                  </li>
                ))}
              </ul>
            </div>
            <div className="rounded-sm border border-line bg-surface-soft/50 p-3 text-[0.78rem]">
              <p className="font-semibold text-ink">Check results</p>
              <ul className="mt-2 space-y-1.5">
                <li className="flex justify-between"><span className="text-muted">Passed</span><span className="tabular-nums text-ink">{passing.length}</span></li>
                <li className="flex justify-between"><span className="text-muted">Warnings</span><span className="tabular-nums text-ink">{warning.length}</span></li>
                <li className="flex justify-between"><span className="text-muted">Failed</span><span className="tabular-nums text-ink">{failing.length}</span></li>
              </ul>
              <p className="mt-3 border-t border-line pt-2 text-[0.72rem] leading-5 text-muted">
                Shows results only. Evidence and remediation details stay private to the organization.
              </p>
            </div>
          </div>
        ) : null}

        {/* How it was verified */}
        <div className="border-t border-line px-5 py-5 sm:px-7">
          <p className="text-[0.72rem] font-semibold uppercase tracking-[0.06em] text-muted">How this was verified</p>
          <ul className="mt-3 space-y-2.5">
            {verification.checks.map((c) => (
              <li key={c.name} className="flex gap-2.5 text-[0.8rem]">
                {c.ok === true ? (
                  <CheckCircle size={18} weight="fill" className="mt-0.5 shrink-0 text-[var(--status-pass)]" aria-label="Passed" />
                ) : c.ok === false ? (
                  <XCircle size={18} weight="fill" className="mt-0.5 shrink-0 text-[var(--severity-critical)]" aria-label="Failed" />
                ) : (
                  <Clock size={18} className="mt-0.5 shrink-0 text-muted" aria-label="Pending" />
                )}
                <span>
                  <span className="font-medium text-ink">{c.name}.</span> <span className="text-muted">{c.detail}</span>
                </span>
              </li>
            ))}
          </ul>
        </div>

        {/* Verify independently */}
        <div className="border-t border-line bg-surface-soft/50 px-5 py-5 sm:px-7">
          <p className="text-[0.85rem] font-semibold text-ink">Verify it yourself</p>
          <p className="mt-1 max-w-2xl text-[0.78rem] leading-5 text-muted">
            You don't have to trust this page. Download the receipt and check the Ed25519 signature with VulnCult's
            published public key, offline, using any standard library.
          </p>
          <div className="mt-3 flex flex-wrap items-center gap-2">
            <Button size="sm" variant="secondary" onClick={() => downloadJson(receipt, `vulncult-receipt-${receipt.seq}.json`)}>
              Download receipt
            </Button>
            <ButtonLink to="/docs/verify-proof" size="sm" variant="ghost">
              How to verify
            </ButtonLink>
          </div>
          <dl className="mt-4 grid gap-2 text-[0.72rem]">
            <Hash label="Entry fingerprint (SHA-256)" value={receipt.entry_hash} />
            <Hash label={`Public key ${receipt.key_id} (Ed25519)`} value={receipt.public_key} />
          </dl>
        </div>
      </div>
    </Shell>
  );
}

function Shell({ children }: { children: React.ReactNode }) {
  return (
    <section className="py-10 sm:py-14">
      <Container className="max-w-3xl">
        <p className="mb-3 text-[0.75rem] font-semibold uppercase tracking-[0.08em] text-muted">VulnCult proof of assessment</p>
        {children}
      </Container>
    </section>
  );
}

function Fact({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div>
      <dt className="text-[0.72rem] text-muted">{label}</dt>
      <dd className="mt-0.5 text-ink">{children}</dd>
    </div>
  );
}

function Hash({ label, value }: { label: string; value: string }) {
  return (
    <div className="min-w-0">
      <dt className="text-muted">{label}</dt>
      <dd className="mt-0.5 flex items-center gap-2">
        <code className="min-w-0 truncate rounded-sm bg-surface px-1.5 py-0.5 font-mono text-ink ring-1 ring-line">{value}</code>
        <CopyButton text={value} label="Copy" />
      </dd>
    </div>
  );
}

export default VerifyPage;
