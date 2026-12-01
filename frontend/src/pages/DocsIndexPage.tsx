import { useMemo, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Link } from 'react-router-dom';
import { MagnifyingGlass } from '@phosphor-icons/react';
import { api } from '../lib/api';
import { Container } from '../components/ui/Container';
import { DocCover } from '../components/graphics/DocCovers';

export function DocsIndexPage() {
  const [query, setQuery] = useState('');
  const docs = useQuery({ queryKey: ['docs'], queryFn: api.docs, staleTime: 60_000 });

  const documents = useMemo(() => {
    const value = query.trim().toLowerCase();
    const summaries = new Map((docs.data?.documents ?? []).map((doc) => [doc.slug, doc.summary ?? '']));
    const categories = (docs.data?.categories ?? []).map((category) => {
      const items = category.documents
        .map((doc) => ({ ...doc, summary: summaries.get(doc.slug) ?? '' }))
        .filter(
          (doc) =>
            !value ||
            doc.title.toLowerCase().includes(value) ||
            doc.slug.toLowerCase().includes(value) ||
            doc.summary.toLowerCase().includes(value),
        );
      return items.map((doc) => ({ ...doc, category: category.name }));
    });
    return categories.flat();
  }, [docs.data, query]);

  return (
    <>
      <section className="border-b border-line bg-surface">
        <Container className="py-10 sm:py-12 lg:py-14">
          <p className="text-[0.75rem] font-semibold text-muted">Documentation</p>
          <h1 className="mt-3 max-w-3xl text-balance font-display text-[2.15rem] font-bold leading-[1.1] tracking-[-0.035em] text-ink sm:text-[2.5rem]">
            VulnCult documentation.
          </h1>
          <p className="mt-3 max-w-2xl text-[0.95rem] leading-7 text-muted">
            How assessments work, what each module checks, and how to use the API, CLI and MCP
            integration.
          </p>

          <label className="mt-6 flex max-w-md items-center gap-2.5 rounded border border-line bg-surface px-4 py-3 shadow-soft focus-within:border-brand-300 focus-within:ring-4 focus-within:ring-brand-500/10">
            <MagnifyingGlass size={16} className="shrink-0 text-muted" aria-hidden="true" />
            <input
              type="search"
              value={query}
              onChange={(event) => setQuery(event.target.value)}
              placeholder="Search documentation"
              aria-label="Search documentation"
              className="w-full bg-transparent text-[0.88rem] font-medium text-ink outline-none placeholder:text-muted/70"
            />
          </label>
        </Container>
      </section>

      <section className="py-12 sm:py-14">
        <Container>
          {docs.isLoading ? (
            <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
              {Array.from({ length: 6 }).map((_, index) => (
                <div
                  key={index}
                  className="h-64 animate-pulse rounded-md border border-line bg-surface"
                  aria-hidden="true"
                />
              ))}
            </div>
          ) : docs.isError ? (
            <div className="rounded-md border border-red-200 bg-red-50 p-6 text-sm font-medium text-red-700 dark:border-red-500/25 dark:bg-red-500/10 dark:text-red-300">
              Documentation could not be loaded. Refresh the page to try again.
            </div>
          ) : documents.length ? (
            <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
              {documents.map((doc) => (
                <Link
                  key={doc.slug}
                  to={`/docs/${doc.slug}`}
                  className="group flex flex-col overflow-hidden rounded-md border border-line bg-surface transition-colors duration-200 hover:border-brand-300 focus-visible:border-brand-500 focus-visible:outline-none focus-visible:ring-4 focus-visible:ring-brand-500/15 dark:hover:border-brand-500/50"
                >
                  <div className="flex justify-center border-b border-line bg-surface-soft/60 px-5 py-5 transition-colors duration-200 group-hover:bg-brand-50/60 dark:group-hover:bg-brand-500/[0.06]">
                    <DocCover slug={doc.slug} className="h-20 w-auto" />
                  </div>
                  <div className="flex flex-1 flex-col p-5">
                    <p className="text-[0.72rem] font-medium text-muted">{doc.category}</p>
                    <h2 className="mt-1 font-display text-[1rem] font-semibold leading-6 tracking-tight text-ink">
                      {doc.title}
                    </h2>
                    {doc.summary ? (
                      <p className="mt-1.5 line-clamp-3 text-[0.8rem] leading-5 text-muted">{doc.summary}</p>
                    ) : null}
                    <span className="mt-auto pt-4 text-[0.75rem] font-semibold text-brand-600 group-hover:underline dark:text-brand-400">
                      Open document
                    </span>
                  </div>
                </Link>
              ))}
            </div>
          ) : (
            <div className="rounded-md border border-dashed border-line-strong bg-surface p-12 text-center">
              <p className="text-sm font-semibold text-ink">No documents match “{query.trim()}”</p>
              <p className="mt-1 text-[0.82rem] text-muted">Try a module name, “API” or “MCP”.</p>
              <button
                type="button"
                onClick={() => setQuery('')}
                className="mt-4 text-[0.8rem] font-semibold text-brand-600 hover:underline dark:text-brand-400"
              >
                Clear search
              </button>
            </div>
          )}
        </Container>
      </section>
    </>
  );
}
