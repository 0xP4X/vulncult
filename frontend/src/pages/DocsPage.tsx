import { useRef } from 'react';
import { useParams } from 'react-router-dom';
import { useQuery } from '@tanstack/react-query';
import { Link } from 'react-router-dom';
import { api } from '../lib/api';
import { cn } from '../lib/utils';
import { Container } from '../components/ui/Container';
import { DocOutline } from '../components/DocOutline';
import type { DocBlock } from '../lib/types';

function DocBlockView({ block }: { block: DocBlock }) {
  if (block.type === 'heading') {
    return (
      <h3 className="mt-8 mb-3 font-display text-lg font-bold tracking-tight text-ink first:mt-0">
        {block.text}
      </h3>
    );
  }
  if (block.type === 'paragraph') {
    return (
      <p
        className="mb-4 text-[0.9rem] leading-7 text-muted"
        dangerouslySetInnerHTML={{ __html: block.html }}
      />
    );
  }
  if (block.type === 'list') {
    const Tag = block.ordered ? 'ol' : 'ul';
    return (
      <Tag
        className={cn(
          'mb-5 space-y-2 pl-5 text-[0.9rem] leading-7 text-muted',
          block.ordered ? 'list-decimal' : 'list-disc',
        )}
      >
        {block.items.map((item, index) => (
          <li key={index} dangerouslySetInnerHTML={{ __html: item }} />
        ))}
      </Tag>
    );
  }
  if (block.type === 'quote') {
    return (
      <blockquote
        className="mb-5 border-l-2 border-brand-500 pl-4 text-[0.9rem] leading-7 text-muted"
        dangerouslySetInnerHTML={{ __html: block.html }}
      />
    );
  }
  if (block.type === 'code') {
    return (
      <pre className="mb-5 overflow-auto rounded-md border border-line bg-surface-soft p-4 text-[0.8rem] leading-6 text-ink">
        <code>{block.code}</code>
      </pre>
    );
  }
  if (block.type === 'table') {
    return (
      <div className="mb-6 overflow-auto rounded-md border border-line">
        <table className="w-full text-left text-[0.84rem]">
          <thead className="bg-surface-soft">
            <tr>
              {block.head.map((cell, index) => (
                <th
                  key={index}
                  className="px-4 py-2.5 font-semibold text-ink"
                  dangerouslySetInnerHTML={{ __html: cell }}
                />
              ))}
            </tr>
          </thead>
          <tbody>
            {block.rows.map((row, rowIndex) => (
              <tr key={rowIndex} className="border-t border-line">
                {row.map((cell, cellIndex) => (
                  <td
                    key={cellIndex}
                    className="px-4 py-2.5 text-muted"
                    dangerouslySetInnerHTML={{ __html: cell }}
                  />
                ))}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    );
  }
  return null;
}

export function DocsPage() {
  const { slug = '' } = useParams();
  const articleRef = useRef<HTMLElement>(null);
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
          
          All documentation
        </Link>

        <div className="mt-8 grid gap-10 lg:grid-cols-[220px_minmax(0,1fr)] lg:gap-12 xl:grid-cols-[200px_minmax(0,1fr)_190px]">
          <aside className="min-w-0 lg:sticky lg:top-24 lg:self-start">
            <p className="flex items-center gap-2 text-[0.66rem] font-bold tracking-[0.04em] text-muted">
              
              Documents
            </p>
            <nav className="mt-3 flex gap-1.5 overflow-x-auto pb-2 lg:flex-col lg:overflow-visible lg:pb-0">
              {(docs.data?.documents ?? []).map((item) => (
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
                  
                  <span className="truncate">{item.title}</span>
                </Link>
              ))}
            </nav>
          </aside>

          <article ref={articleRef} className="min-w-0 rounded-md border border-line bg-surface p-6 shadow-soft sm:p-9">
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
                  
                  Return to documentation
                </Link>
              </div>
            ) : (
              <>
                <header className="mb-8">
                  {doc.data?.category ? (
                    <p className="mb-2 text-[0.68rem] font-bold tracking-[0.08em] uppercase text-muted">
                      {doc.data.category}
                    </p>
                  ) : null}
                  <h1 className="font-display text-3xl font-bold tracking-tight text-ink sm:text-4xl">
                    {doc.data?.title}
                  </h1>
                  {doc.data?.summary ? (
                    <p className="mt-3 max-w-2xl text-[0.95rem] leading-7 text-muted">
                      {doc.data.summary}
                    </p>
                  ) : null}
                </header>
                <div className="space-y-6">
                  {(doc.data?.sections ?? []).map((section, sectionIndex) => (
                    <section key={sectionIndex}>
                      {section.heading ? (
                        <h2 className="mb-4 mt-10 font-display text-xl font-bold tracking-tight text-ink first:mt-0">
                          {section.heading}
                        </h2>
                      ) : null}
                      {section.blocks.map((block, blockIndex) => (
                        <DocBlockView key={blockIndex} block={block} />
                      ))}
                    </section>
                  ))}
                </div>
              </>
            )}
          </article>
          <aside className="hidden xl:sticky xl:top-24 xl:block xl:self-start">
            <DocOutline target={articleRef} contentKey={String(slug + (doc.data?.sections?.length ?? 0))} />
          </aside>
        </div>
      </Container>
    </div>
  );
}
