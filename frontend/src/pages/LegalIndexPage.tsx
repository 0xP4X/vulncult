import { useQuery } from '@tanstack/react-query';
import { Link } from 'react-router-dom';
import {
  ArrowRight,
  Cookie,
  FileText,
  Fingerprint,
  HardDrives,
  Lifebuoy,
  Lock,
  Receipt,
  Robot,
  Scales,
  ShieldCheck,
  ShieldWarning,
  type Icon,
} from '@phosphor-icons/react';
import { api } from '../lib/api';
import type { LegalSummary } from '../lib/types';
import { Container } from '../components/ui/Container';

const icons: Record<string, Icon> = {
  terms: Scales,
  refund: Receipt,
  privacy: Fingerprint,
  cookies: Cookie,
  'acceptable-use': ShieldWarning,
  dpa: FileText,
  security: Lock,
  'ai-policy': Robot,
  subprocessors: HardDrives,
  disclosure: Lifebuoy,
};

function DocumentCard({ doc }: { doc: LegalSummary }) {
  const Icon = icons[doc.slug] ?? ShieldCheck;
  return (
    <Link
      to={`/legal/${doc.slug}`}
      className="group flex min-h-[176px] flex-col rounded-md border border-line bg-surface p-5 shadow-soft transition duration-200 hover:border-brand-200 hover:shadow-card"
    >
      <span className="flex h-10 w-10 items-center justify-center rounded bg-brand-50 text-brand-600 transition group-hover:bg-brand-500 group-hover:text-white dark:bg-white/5 dark:text-brand-300 dark:group-hover:bg-brand-500 dark:group-hover:text-white">
        <Icon className="h-[18px] w-[18px]" aria-hidden="true" />
      </span>
      <h2 className="mt-4 font-display text-[1rem] font-bold leading-6 tracking-tight text-ink">
        {doc.title}
      </h2>
      <p className="mt-2 line-clamp-3 text-[0.8rem] leading-6 text-muted">{doc.summary}</p>
      <span className="mt-auto inline-flex items-center gap-1.5 pt-4 text-[0.75rem] font-bold text-brand-600 dark:text-brand-400">
        Read document
        <ArrowRight className="h-3.5 w-3.5 transition group-hover:translate-x-0.5" aria-hidden="true" />
      </span>
    </Link>
  );
}

export function LegalIndexPage() {
  const legal = useQuery({ queryKey: ['legal'], queryFn: api.legal, staleTime: 60_000 });
  const groups = [
    { title: 'Legal', description: 'The agreement, privacy terms, and acceptable use rules.' },
    { title: 'Trust', description: 'Implemented controls, AI boundaries, and disclosure paths.' },
  ];

  return (
    <>
      <section className="border-b border-line bg-surface">
        <Container className="py-12 sm:py-14 lg:py-16">
          <span className="inline-flex items-center gap-2 rounded border border-line bg-surface-soft px-3.5 py-1.5 text-[0.7rem] font-semibold tracking-[0.04em] text-muted-strong">
            <Scales className="h-3.5 w-3.5 text-brand-500" aria-hidden="true" />
            Legal and trust
          </span>
          <h1 className="mt-5 max-w-3xl text-balance font-display text-[2.15rem] font-bold leading-[1.1] tracking-[-0.035em] text-ink sm:text-[2.5rem]">
            Clear terms for authorized security work.
          </h1>
          <p className="mt-4 max-w-2xl text-[0.95rem] leading-7 text-muted">
            Authorization, data handling, payment terms, and the limits of what a scan can prove.
            Every document is versioned with the product.
          </p>
          <p className="mt-5 text-[0.75rem] font-medium text-muted">
            Version {legal.data?.version ?? '2026-10-23'}
          </p>
        </Container>
      </section>

      <section className="py-14 sm:py-16">
        <Container className="space-y-12">
          {legal.isError ? (
            <div className="rounded-md border border-red-200 bg-red-50 p-6 text-sm font-medium text-red-700 dark:border-red-500/25 dark:bg-red-500/10 dark:text-red-300">
              Could not load legal documents. Refresh the page and try again.
            </div>
          ) : (
            groups.map((group) => {
              const docs = (legal.data?.documents ?? []).filter(
                (doc) => doc.category === group.title,
              );
              return (
                <div key={group.title}>
                  <div className="max-w-2xl">
                    <h2 className="font-display text-xl font-bold tracking-tight text-ink">
                      {group.title}
                    </h2>
                    <p className="mt-1.5 text-[0.84rem] leading-6 text-muted">
                      {group.description}
                    </p>
                  </div>
                  <div className="mt-5 grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
                    {legal.isLoading
                      ? Array.from({ length: group.title === 'Legal' ? 6 : 4 }).map((_, index) => (
                          <div
                            key={index}
                            className="h-48 animate-pulse rounded-md border border-line bg-surface"
                            aria-hidden="true"
                          />
                        ))
                      : docs.map((doc) => <DocumentCard key={doc.slug} doc={doc} />)}
                  </div>
                </div>
              );
            })
          )}

          <div className="rounded-md border border-line bg-surface-soft p-5 text-[0.78rem] leading-6 text-muted">
            Questions about these documents? Contact{' '}
            <a
              href="mailto:legal@vulncult.com"
              className="font-semibold text-brand-600 hover:text-brand-700 dark:text-brand-400"
            >
              legal@vulncult.com
            </a>
            .
          </div>
        </Container>
      </section>
    </>
  );
}
