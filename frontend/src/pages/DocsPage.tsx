import { useQuery } from '@tanstack/react-query';
import { Link, useParams } from 'react-router-dom';
import { ArrowLeft, BookOpen, FileText } from '@phosphor-icons/react';
import { api } from '../lib/api';
import { cn } from '../lib/utils';
import { Container } from '../components/ui/Container';

export function DocsPage() {
  const { slug = '' } = useParams();
  const docs = useQuery({ queryKey: ['docs'], queryFn: api.docs, staleTime: 60_000 });
  const doc = useQuery({
    queryKey: ['doc', slug],
    queryFn: () => api.doc(slug),
    enabled: Boolean(slug),
    retry: false,
  });

  return (
    <div className="border-b border-line">
      <Container className="py-10 sm:py-12">
        <Link
          to="/docs"
          className="inline-flex items-center gap-1.5 text-[0.78rem] font-semibold text-muted transition hover:text-brand-600"
        >
          <ArrowLeft className="h-3.5 w-3.5" />
          All documentation
        </Link>

        <div className="mt-8 grid gap-10 lg:grid-cols-[220px_minmax(0,1fr)] lg:gap-14">
          <aside className="min-w-0 lg:sticky lg:top-24 lg:self-start">
            <p className="flex items-center gap-2 text-[0.66rem] font-bold tracking-[0.04em] text-muted">
              <BookOpen className="h-3.5 w-3.5 text-brand-500" />
              Documents
            </p>
            <nav className="mt-3 flex gap-1.5 overflow-x-auto pb-2 lg:flex-col lg:overflow-visible lg:pb-0">
              {(docs.data ?? []).map((item) => (
                <Link
                  key={item.slug}
                  to={`/docs/${item.slug}`}
                  className={cn(
                    'flex shrink-0 items-center gap-2 rounded px-3 py-2 text-[0.79rem] font-medium transition lg:shrink',
                    item.slug === slug
                      ? 'bg-brand-50 font-semibold text-brand-700 dark:bg-white/5 dark:text-brand-300'
                      : 'text-muted hover:bg-surface-soft hover:text-ink',
                  )}
                >
                  <FileText className="h-3.5 w-3.5 shrink-0 opacity-60" />
                  <span className="truncate">{item.title}</span>
                </Link>
              ))}
            </nav>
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
                  The guide you requested does not exist or could not be loaded.
                </p>
                <Link
                  to="/docs"
                  className="mt-5 inline-flex items-center gap-1.5 text-sm font-semibold text-brand-600"
                >
                  <ArrowLeft className="h-4 w-4" />
                  Return to documentation
                </Link>
              </div>
            ) : (
              <div
                className="prose-docs"
                dangerouslySetInnerHTML={{ __html: doc.data?.html ?? '' }}
              />
            )}
          </article>
        </div>
      </Container>
    </div>
  );
}
