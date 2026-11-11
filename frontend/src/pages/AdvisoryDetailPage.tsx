import { useQuery } from '@tanstack/react-query';
import { Link, useParams } from 'react-router-dom';
import {
  ArrowLeft,
  ArrowUpRight,
  SealCheck,
  CalendarDots,
  ArrowSquareOut,
  Flask,
  Stack,
  LinkSimple,
  ShieldWarning,
  ShieldCheck,
  type Icon,
} from '@phosphor-icons/react';
import type { ReactNode } from 'react';
import { api } from '../lib/api';
import type { AdvisoryDetail, AdvisorySafetyClass } from '../lib/types';
import {
  AdvisorySeverityBadge,
  AdvisoryStatusBadge,
  ExploitedBadge,
} from '../components/AdvisoryBadges';
import { Container } from '../components/ui/Container';
import { PageHero } from '../components/ui/PageHero';
import { cn, formatDay } from '../lib/utils';

const sourceLabels: Record<string, string> = {
  'cisa-kev': 'CISA KEV',
  nvd: 'NVD',
};

const safetyLabels: Record<AdvisorySafetyClass, string> = {
  passive: 'Passive discovery',
  active_safe: 'Active safe',
  lab_only: 'Lab only',
};

export function AdvisoryDetailPage() {
  const { cveId = '' } = useParams();
  const advisory = useQuery({
    queryKey: ['advisory', cveId],
    queryFn: () => api.advisory(cveId),
    retry: false,
  });

  if (advisory.isLoading) {
    return (
      <Container className="py-14">
        <div className="h-8 w-40 animate-pulse rounded bg-surface-soft" />
        <div className="mt-6 h-16 w-2/3 animate-pulse rounded bg-surface-soft" />
        <div className="mt-3 h-5 w-1/2 animate-pulse rounded bg-surface-soft" />
        <div className="mt-8 grid gap-5 lg:grid-cols-[minmax(0,2fr)_minmax(280px,1fr)]">
          <div className="h-72 animate-pulse rounded-md bg-surface-soft" />
          <div className="h-72 animate-pulse rounded-md bg-surface-soft" />
        </div>
      </Container>
    );
  }

  if (advisory.isError || !advisory.data) {
    return (
      <Container className="py-16">
        <div className="mx-auto max-w-lg rounded-md border border-line bg-surface p-8 text-center shadow-soft">
          <span className="mx-auto flex h-12 w-12 items-center justify-center rounded-full bg-surface-soft text-muted">
            <ShieldWarning className="h-5 w-5" />
          </span>
          <h1 className="mt-4 text-xl font-bold text-ink">Advisory not found</h1>
          <p className="mt-2 text-sm leading-6 text-muted">
            The catalog does not contain <span className="font-mono">{cveId}</span>. It may be
            awaiting import or was retired.
          </p>
          <Link
            to="/intelligence"
            className="mt-5 inline-flex items-center gap-2 text-sm font-semibold text-brand-600 hover:text-brand-700 dark:text-brand-400"
          >
            <ArrowLeft className="h-4 w-4" />
            Back to intelligence
          </Link>
        </div>
      </Container>
    );
  }

  const data = advisory.data;
  const sourceLabel = sourceLabels[data.source] ?? data.source;
  const references = data.references.filter((reference) => safeExternalUrl(reference.url));

  return (
    <>
      <PageHero
        eyebrow={`Advisory · ${data.cve_id}`}
        title={data.title}
        description={`${sourceLabel} metadata imported for ${data.products.length ? data.products.slice(0, 3).join(', ') : 'an unlisted product'}.`}
      >
        <div className="flex flex-wrap items-center gap-2">
          <AdvisorySeverityBadge severity={data.severity} score={data.cvss_score} />
          <AdvisoryStatusBadge status={data.status} />
          {data.known_exploited ? (
            <ExploitedBadge ransomware={data.known_ransomware} />
          ) : null}
          {data.check_id ? (
            <span className="inline-flex items-center gap-1.5 rounded border border-violet-200 bg-violet-50 px-2.5 py-1 text-[0.68rem] font-bold tracking-[0.04em] text-violet-700 dark:border-violet-500/25 dark:bg-violet-500/10 dark:text-violet-300">
              <SealCheck className="h-3.5 w-3.5" />
              {data.check_id}
            </span>
          ) : null}
        </div>
      </PageHero>

      <section className="py-10 sm:py-12">
        <Container>
          <Link
            to="/intelligence"
            className="inline-flex items-center gap-1.5 text-[0.78rem] font-semibold text-muted transition hover:text-ink"
          >
            <ArrowLeft className="h-4 w-4" />
            Back to intelligence
          </Link>

          <div className="mt-5">
            {data.status === 'lab_verified' ? (
              <Notice
                tone="emerald"
                icon={Flask}
                title="Validated"
                body="A controlled proof completed for this advisory. Verification applies to the recorded lab conditions, not every environment."
              />
            ) : data.check_id ? (
              <Notice
                tone="violet"
                icon={SealCheck}
                title="Detection check implemented"
                body={`Check ${data.check_id} is available. Status is ${statusLabel(data.status)}; safety class is ${safetyLabels[data.safety_class] ?? data.safety_class}.`}
              />
            ) : (
              <Notice
                tone="amber"
                icon={ShieldWarning}
                title="Metadata only"
                body="No automated detection check has been implemented or verified for this advisory. Importing a CVE does not imply that a target is affected."
              />
            )}
          </div>

          <div className="mt-6 grid gap-6 lg:grid-cols-[minmax(0,2fr)_minmax(280px,1fr)] lg:items-start">
            <div className="space-y-5">
              <Card title="Description">
                <p className="whitespace-pre-line text-[0.88rem] leading-7 text-muted-strong">
                  {data.description || 'The source did not provide a description.'}
                </p>
              </Card>

              {data.required_action ? (
                <Card title="Required action">
                  <div className="flex items-start gap-3 rounded border border-amber-200 bg-amber-50 p-4 text-[0.84rem] leading-6 text-amber-800 dark:border-amber-500/25 dark:bg-amber-500/10 dark:text-amber-200">
                    <ShieldCheck className="mt-0.5 h-4 w-4 shrink-0" />
                    <span>{data.required_action}</span>
                  </div>
                </Card>
              ) : null}

              <Card title="Affected products and ranges" icon={Stack}>
                {data.affected.length ? (
                  <div className="divide-y divide-line">
                    {affectedRows(data.affected).map((row, index) => {
                      return (
                        <div
                          key={`${row.identity}-${row.range}-${index}`}
                          className="flex flex-col gap-1 py-3 first:pt-0 last:pb-0 sm:flex-row sm:items-center sm:justify-between sm:gap-4"
                        >
                          <span className="text-[0.82rem] font-semibold text-ink">
                            {row.identity || 'Unspecified product'}
                          </span>
                          <span className="text-[0.75rem] font-medium text-muted">
                            {row.range || 'Version range not listed'}
                          </span>
                        </div>
                      );
                    })}
                  </div>
                ) : (
                  <p className="text-[0.82rem] leading-6 text-muted">
                    The source did not provide affected product ranges. Enrich this record from
                    NVD before implementing a check.
                  </p>
                )}

                {data.fixed_versions.length ? (
                  <div className="mt-4 border-t border-line pt-4">
                    <p className="text-[0.68rem] font-bold tracking-[0.04em] text-muted">
                      Fixed versions
                    </p>
                    <div className="mt-2 flex flex-wrap gap-1.5">
                      {data.fixed_versions.map((version) => (
                        <span
                          key={version}
                          className="rounded-md bg-surface-soft px-2 py-1 font-mono text-[0.7rem] font-semibold text-muted-strong"
                        >
                          {version}
                        </span>
                      ))}
                    </div>
                  </div>
                ) : null}
              </Card>

              {references.length ? (
                <Card title="References" icon={LinkSimple}>
                  <ul className="space-y-2.5">
                    {references.map((reference) => {
                      const href = safeExternalUrl(reference.url);
                      return (
                        <li key={reference.url}>
                          <a
                            href={href}
                            target="_blank"
                            rel="noreferrer"
                            className="group flex items-start gap-2 text-[0.8rem] leading-6 text-brand-600 transition hover:text-brand-700 dark:text-brand-400"
                          >
                            <ArrowSquareOut className="mt-1 h-3.5 w-3.5 shrink-0" />
                            <span className="break-all">{reference.url}</span>
                          </a>
                        </li>
                      );
                    })}
                  </ul>
                </Card>
              ) : null}
            </div>

            <aside className="space-y-4">
              <div className="rounded-md border border-line bg-surface p-5 shadow-soft">
                <h2 className="text-[0.7rem] font-bold tracking-[0.04em] text-muted">
                  Record
                </h2>
                <dl className="mt-4 space-y-3.5 text-[0.78rem]">
                  <MetaRow label="CVE">{data.cve_id}</MetaRow>
                  <MetaRow label="Severity">
                    {data.severity === 'unknown'
                      ? 'Not scored by source'
                      : data.severity.toUpperCase()}
                  </MetaRow>
                  <MetaRow label="CVSS">
                    {data.cvss_score !== null && data.cvss_score !== undefined && !isNaN(parseFloat(String(data.cvss_score))) ? parseFloat(String(data.cvss_score)).toFixed(1) : '—'}
                    {data.cvss_vector ? (
                      <span className="mt-1 block break-all font-mono text-[0.64rem] leading-4 text-muted">
                        {data.cvss_vector}
                      </span>
                    ) : null}
                  </MetaRow>
                  <MetaRow label="Published">
                    <span className="inline-flex items-center gap-1.5">
                      <CalendarDots className="h-3.5 w-3.5 text-muted" />
                      {formatDay(data.published)}
                    </span>
                  </MetaRow>
                  <MetaRow label="Modified">{formatDay(data.modified)}</MetaRow>
                  <MetaRow label="Source">{sourceLabel}</MetaRow>
                  {data.known_exploited ? (
                    <>
                      <MetaRow label="KEV added">{formatDay(data.exploit_added)}</MetaRow>
                      <MetaRow label="KEV due">
                        {data.kev_due_date ? formatDay(data.kev_due_date) : '—'}
                      </MetaRow>
                    </>
                  ) : null}
                  <MetaRow label="Safety class">
                    {safetyLabels[data.safety_class] ?? data.safety_class}
                  </MetaRow>
                  <MetaRow label="Check">{data.check_id || 'Not implemented'}</MetaRow>
                  <MetaRow label="CWE">
                    {data.cwe_ids.length ? data.cwe_ids.join(', ') : '—'}
                  </MetaRow>
                </dl>

                <a
                  href={safeExternalUrl(data.source_url) ?? `https://nvd.nist.gov/vuln/detail/${data.cve_id}`}
                  target="_blank"
                  rel="noreferrer"
                  className="mt-5 inline-flex items-center gap-1.5 text-[0.76rem] font-semibold text-brand-600 transition hover:text-brand-700 dark:text-brand-400"
                >
                  View source record
                  <ArrowUpRight className="h-3.5 w-3.5" />
                </a>
              </div>

              <div className="rounded-md border border-line bg-surface-soft/60 p-5">
                <p className="flex items-start gap-2 text-[0.74rem] leading-6 text-muted">
                  <ShieldCheck className="mt-0.5 h-4 w-4 shrink-0 text-emerald-600" />
                  Only assess systems you own or are explicitly authorized to test.
                </p>
              </div>
            </aside>
          </div>
        </Container>
      </section>
    </>
  );
}

function Card({
  title,
  icon: Icon,
  children,
}: {
  title: string;
  icon?: Icon;
  children: ReactNode;
}) {
  return (
    <section className="rounded-md border border-line bg-surface p-5 shadow-soft sm:p-6">
      <h2 className="flex items-center gap-2 text-[0.72rem] font-bold tracking-[0.04em] text-muted">
        {Icon ? <Icon className="h-3.5 w-3.5" /> : null}
        {title}
      </h2>
      <div className="mt-3">{children}</div>
    </section>
  );
}

function MetaRow({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div>
      <dt className="text-[0.66rem] font-bold tracking-[0.04em] text-muted">{label}</dt>
      <dd className="mt-0.5 font-medium text-muted-strong">{children}</dd>
    </div>
  );
}

function Notice({
  tone,
  icon: Icon,
  title,
  body,
}: {
  tone: 'emerald' | 'violet' | 'amber';
  icon: Icon;
  title: string;
  body: string;
}) {
  const styles = {
    emerald:
      'border-emerald-200 bg-emerald-50 text-emerald-800 dark:border-emerald-500/25 dark:bg-emerald-500/10 dark:text-emerald-200',
    violet:
      'border-violet-200 bg-violet-50 text-violet-800 dark:border-violet-500/25 dark:bg-violet-500/10 dark:text-violet-200',
    amber:
      'border-amber-200 bg-amber-50 text-amber-800 dark:border-amber-500/25 dark:bg-amber-500/10 dark:text-amber-200',
  };

  return (
    <div className={cn('flex items-start gap-3 rounded-md border p-4', styles[tone])}>
      <Icon className="mt-0.5 h-4 w-4 shrink-0" />
      <div>
        <p className="text-[0.82rem] font-bold">{title}</p>
        <p className="mt-0.5 text-[0.78rem] leading-6 opacity-90">{body}</p>
      </div>
    </div>
  );
}

function affectedRow(item: Record<string, unknown>) {
  const vendor = text(item.vendor);
  const product = text(item.product);
  const criteria = text(item.criteria);
  const identity = [vendor, product].filter(Boolean).join(' ') || criteria || '';
  const version = text(item.version);
  const lessThan = text(item.less_than);
  const lessThanOrEqual = text(item.less_than_or_equal);
  const startIncluding = text(item.version_start_including);
  const startExcluding = text(item.version_start_excluding);
  const endIncluding = text(item.version_end_including);
  const endExcluding = text(item.version_end_excluding);
  const parts: string[] = [];
  if (version) parts.push(`version ${version}`);
  if (lessThan) parts.push(`before ${lessThan}`);
  if (lessThanOrEqual) parts.push(`up to ${lessThanOrEqual}`);
  if (startIncluding) parts.push(`from ${startIncluding}`);
  if (startExcluding) parts.push(`after ${startExcluding}`);
  if (endIncluding) parts.push(`through ${endIncluding}`);
  if (endExcluding) parts.push(`before ${endExcluding}`);
  return { identity, range: parts.join(', ') };
}

function affectedRows(items: Array<Record<string, unknown>>) {
  const rows = items.map(affectedRow);
  const detailed = new Set(rows.filter((row) => row.range).map((row) => row.identity));
  const seen = new Set<string>();
  return rows.filter((row) => {
    if (!row.range && detailed.has(row.identity)) return false;
    const key = `${row.identity}|${row.range}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}

function text(value: unknown) {
  return typeof value === 'string' ? value.trim() : '';
}

function statusLabel(status: AdvisoryDetail['status']) {
  return status.replaceAll('_', ' ');
}

function safeExternalUrl(value: string) {
  if (!value) return undefined;
  try {
    const url = new URL(value);
    return url.protocol === 'https:' || url.protocol === 'http:' ? url.toString() : undefined;
  } catch {
    return undefined;
  }
}
