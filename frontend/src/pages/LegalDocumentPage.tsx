import { useEffect } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Link, useParams } from 'react-router-dom';
import { ArrowLeft, BookOpen, FileText, Scales } from '@phosphor-icons/react';
import { api } from '../lib/api';
import { cn } from '../lib/utils';
import { Container } from '../components/ui/Container';

export function LegalDocumentPage() {
  const { slug = '' } = useParams();
  const legal = useQuery({ queryKey: ['legal'], queryFn: api.legal, staleTime: 60_000 });
  const doc = useQuery({
    queryKey: ['legal-doc', slug],
    queryFn: () => api.legalDoc(slug),
    enabled: Boolean(slug),
    retry: false,
  });

  useEffect(() => {
    window.scrollTo(0, 0);
  }, [slug]);

  const current = (legal.data?.documents ?? []).find((item) => item.slug === slug);

  return (
    <div className="border-b border-line">
      <Container className="py-10 sm:py-12">
        <Link
          to="/legal"
          className="inline-flex items-center gap-1.5 text-[0.78rem] font-semibold text-muted transition hover:text-brand-600"
        >
          <ArrowLeft className="h-3.5 w-3.5" aria-hidden="true" />
          Legal and trust
        </Link>

        <div className="mt-8 grid gap-10 lg:grid-cols-[220px_minmax(0,1fr)] lg:gap-14">
          <aside className="min-w-0 lg:sticky lg:top-24 lg:self-start">
            <p className="flex items-center gap-2 text-[0.66rem] font-bold tracking-[0.04em] text-muted">
              <BookOpen className="h-3.5 w-3.5 text-brand-500" aria-hidden="true" />
              Documents
            </p>
            <nav className="mt-3 flex gap-1.5 overflow-x-auto pb-2 lg:flex-col lg:overflow-visible lg:pb-0">
              {(legal.data?.documents ?? []).map((item) => (
                <Link
                  key={item.slug}
                  to={`/legal/${item.slug}`}
                  className={cn(
                    'flex shrink-0 items-center gap-2 rounded px-3 py-2 text-[0.79rem] font-medium transition lg:shrink',
                    item.slug === slug
                      ? 'bg-brand-50 font-semibold text-brand-700 dark:bg-white/5 dark:text-brand-300'
                      : 'text-muted hover:bg-surface-soft hover:text-ink',
                  )}
                >
                  <FileText className="h-3.5 w-3.5 shrink-0 opacity-60" aria-hidden="true" />
                  <span className="truncate">{item.title}</span>
                </Link>
              ))}
            </nav>
            {current ? (
              <p className="mt-4 hidden text-[0.7rem] font-medium text-muted lg:block">
                {current.category} · Version {current.version}
              </p>
            ) : null}
          </aside>

          <article className="min-w-0 rounded-md border border-line bg-surface p-6 shadow-soft sm:p-9">
            {doc.isLoading ? (
              <div className="space-y-4" aria-label="Loading document">
                <div className="h-9 w-2/3 animate-pulse rounded bg-surface-soft" />
                <div className="h-4 w-full animate-pulse rounded bg-surface-soft" />
                <div className="h-4 w-11/12 animate-pulse rounded bg-surface-soft" />
                <div className="h-4 w-4/5 animate-pulse rounded bg-surface-soft" />
              </div>
            ) : doc.isError ? (
              <div>
                <h1 className="font-display text-2xl font-bold tracking-tight text-ink">
                  Document not found
                </h1>
                <p className="mt-2 text-sm text-muted">
                  This legal or trust document does not exist or could not be loaded.
                </p>
                <Link
                  to="/legal"
                  className="mt-5 inline-flex items-center gap-1.5 text-sm font-semibold text-brand-600"
                >
                  <ArrowLeft className="h-4 w-4" aria-hidden="true" />
                  Return to legal and trust
                </Link>
              </div>
            ) : (
              <>
                <div className="mb-6 flex flex-wrap items-center gap-2 border-b border-line pb-4 text-[0.7rem] font-semibold text-muted">
                  <span className="inline-flex items-center gap-1.5 rounded border border-line bg-surface-soft px-2.5 py-1">
                    <Scales className="h-3.5 w-3.5 text-brand-500" aria-hidden="true" />
                    {doc.data?.category}
                  </span>
                  <span>Version {doc.data?.version}</span>
                </div>
                <div
                  className="prose-docs"
                  dangerouslySetInnerHTML={{ __html: doc.data?.html ?? '' }}
                />
              </>
            )}
          </article>
        </div>
      </Container>
    </div>
  );
}
