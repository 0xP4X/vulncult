import { useMemo, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Link } from 'react-router-dom';
import { ArrowRight, BookOpen, FileText, MagnifyingGlass, ShieldCheck } from '@phosphor-icons/react';
import { api } from '../lib/api';
import { Container } from '../components/ui/Container';
import { Mark } from '../components/ui/Mark';

export function DocsIndexPage() {
  const [query, setQuery] = useState('');
  const docs = useQuery({ queryKey: ['docs'], queryFn: api.docs, staleTime: 60_000 });

  const documentsByCategory = useMemo(() => {
    const value = query.trim().toLowerCase();
    const categories = (docs.data?.categories ?? []).map((category) => {
      const name = category.name as string;
      const items = (category.documents as Array<{ slug: string; title: string }>)
        .filter(
          (doc) =>
            !value ||
            doc.title.toLowerCase().includes(value) ||
            doc.slug.toLowerCase().includes(value),
        );
      return { name, items };
    });
    return categories.filter((category) => category.items.length > 0);
  }, [docs.data?.categories, query]);

  return (
    <>
      <section className="border-b border-line bg-surface">
        <Container className="py-12 sm:py-14 lg:py-16">
          <div className="flex items-center gap-4">
            <Mark variant="lock" className="h-12 w-12 text-ink" title="VulnCult" />
            <span className="inline-flex items-center gap-2 rounded border border-line bg-surface-soft px-3.5 py-1.5 text-[0.7rem] font-semibold tracking-[0.04em] text-muted-strong">
              <BookOpen className="h-3.5 w-3.5 text-brand-500" />
              Documentation
            </span>
          </div>
          <h1 className="mt-5 max-w-3xl text-balance font-display text-[2.15rem] font-bold leading-[1.1] tracking-[-0.035em] text-ink sm:text-[2.5rem]">
            VulnCult documentation.
          </h1>
          <p className="mt-4 max-w-2xl text-[0.95rem] leading-7 text-muted">
            Verification method, module catalog, API reference, AI and MCP integration, account access and operating requirements.
          </p>

          <div className="mt-7 flex max-w-md items-center gap-2.5 rounded border border-line bg-surface px-4 py-3 shadow-soft focus-within:border-brand-300 focus-within:ring-4 focus-within:ring-brand-500/10">
            <MagnifyingGlass className="h-4 w-4 shrink-0 text-muted" />
            <input
              value={query}
              onChange={(event) => setQuery(event.target.value)}
              placeholder="Search the documentation"
              aria-label="Search documentation"
              className="w-full bg-transparent text-[0.88rem] font-medium text-ink outline-none placeholder:text-muted/70"
            />
          </div>
        </Container>
      </section>

      <section className="py-14 sm:py-16">
        <Container>
          {docs.isLoading ? (
            <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
              {Array.from({ length: 8 }).map((_, index) => (
                <div
                  key={index}
                  className="h-40 animate-pulse rounded-md border border-line bg-surface"
                  aria-hidden="true"
                />
              ))}
            </div>
          ) : docs.isError ? (
            <div className="rounded-md border border-red-200 bg-red-50 p-6 text-sm font-medium text-red-700 dark:border-red-500/25 dark:bg-red-500/10 dark:text-red-300">
              Could not load documentation. Refresh the page and try again.
            </div>
          ) : documentsByCategory.length ? (
            <>
              {documentsByCategory.map((category) => (
                <section
                  key={category.name as string}
                  className="mt-10 first:mt-0"
                >
                  <h2 className="text-[0.7rem] font-bold tracking-[0.08em] uppercase text-muted">
                    {category.name}
                  </h2>
                  <div className="mt-4 grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
                    {(category.items as Array<{ slug: string; title: string }>).map((doc) => (
                      <Link
                        key={doc.slug}
                        to={`/docs/${doc.slug}`}
                        className="group flex min-h-[176px] flex-col rounded-md border border-line bg-surface p-5 shadow-soft transition duration-200 hover:border-brand-200 hover:shadow-card"
                      >
                        <span className="flex h-10 w-10 items-center justify-center rounded-md bg-brand-50 text-brand-600 transition group-hover:bg-brand-500 group-hover:text-white dark:bg-white/5 dark:text-brand-300 dark:group-hover:bg-brand-500 dark:group-hover:text-white">
                          <FileText className="h-[18px] w-[18px]" />
                        </span>
                        <h3 className="mt-4 font-display text-[1rem] font-bold leading-6 tracking-tight text-ink">
                          {doc.title}
                        </h3>
                        <span className="mt-auto inline-flex items-center gap-1.5 pt-4 text-[0.75rem] font-bold text-brand-600 dark:text-brand-400">
                          Open document
                          <ArrowRight className="h-3.5 w-3.5 transition group-hover:translate-x-0.5" />
                        </span>
                      </Link>
                    ))}
                  </div>
                </section>
              ))}
            </>
          ) : (
            <div className="rounded-md border border-dashed border-line-strong bg-surface p-12 text-center">
              <p className="text-sm font-bold text-ink">No matching documents</p>
              <p className="mt-1 text-[0.82rem] text-muted">Try a different search term.</p>
            </div>
          )}

          <p className="mt-8 flex items-center gap-2 text-[0.78rem] font-medium text-muted">
            <ShieldCheck className="h-4 w-4 text-emerald-600" />
            Documentation is versioned with the scanner. Report inaccuracies to{' '}
            <a href="mailto:security@vulncult.com" className="font-semibold text-brand-600 hover:text-brand-700 dark:text-brand-400">
              security@vulncult.com
            </a>
            .
          </p>
        </Container>
      </section>
    </>
  );
}
