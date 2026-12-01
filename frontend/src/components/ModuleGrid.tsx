import { useMemo } from 'react';
import type { ModuleInfo } from '../lib/types';
import { cn } from '../lib/utils';
import { Dot, SeverityBadge } from './ui/Badge';


export function ModuleGrid({
  modules,
  category,
  onCategoryChange,
}: {
  modules: ModuleInfo[];
  category: string;
  onCategoryChange: (value: string) => void;
}) {
  // Filters come from the catalog itself so no category is left out.
  const filters = useMemo(() => {
    const counts = new Map<string, number>();
    for (const module of modules) counts.set(module.category, (counts.get(module.category) ?? 0) + 1);
    return [
      { label: 'All', value: 'all', count: modules.length },
      ...[...counts.entries()].map(([label, count]) => ({ label, value: label.toLowerCase(), count })),
    ];
  }, [modules]);

  const visible = useMemo(() => {
    if (category === 'all') return modules;
    return modules.filter((module) => module.category.toLowerCase() === category);
  }, [modules, category]);

  return (
    <div>
      <div className="mb-8 flex flex-wrap items-center gap-2">
        {filters.map((filter) => (
          <button
            key={filter.value}
            type="button"
            onClick={() => onCategoryChange(filter.value)}
            aria-pressed={category === filter.value}
            className={cn(
              'rounded px-4 py-2 text-[0.8rem] font-semibold transition',
              category === filter.value
                ? 'bg-navy-900 text-white shadow-soft dark:bg-white dark:text-navy-900'
                : 'border border-line bg-surface text-muted-strong hover:border-brand-200 hover:text-ink',
            )}
          >
            {filter.label}
            <span className={cn('ml-1.5 tabular-nums', category === filter.value ? 'opacity-70' : 'text-muted')}>{filter.count}</span>
          </button>
        ))}
        <span className="ml-auto hidden text-[0.75rem] font-semibold text-muted sm:block">
          {visible.length} module{visible.length === 1 ? '' : 's'}
        </span>
      </div>

      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
        {visible.map((module) => {
          return (
            <article
              key={module.id}
              className="group flex flex-col rounded-md border border-line bg-surface p-5 shadow-soft transition duration-200 hover:border-brand-200 hover:shadow-card"
            >
              <div className="flex items-start justify-between gap-3">
                <span className="text-[0.68rem] font-semibold text-muted">
                  {module.category}
                </span>
                <span className="rounded bg-emerald-50 px-2.5 py-1 text-[0.62rem] font-bold tracking-[0.04em] text-emerald-700 ring-1 ring-inset ring-emerald-200 dark:bg-emerald-500/10 dark:text-emerald-300 dark:ring-emerald-500/25">
                  Available
                </span>
              </div>

              <h3 className="mt-4 font-display text-[1rem] font-semibold tracking-tight text-ink">
                {module.name}
              </h3>
              {module.cves?.length ? (
                <p className="mt-1 font-mono text-[0.66rem] font-semibold text-brand-600 dark:text-brand-400">
                  {module.cves.join(' · ')}
                </p>
              ) : null}
              <p className="mt-2 flex-1 text-[0.82rem] leading-6 text-muted">
                {module.description}
              </p>
              {module.fixed_versions?.length ? (
                <p className="mt-2 text-[0.7rem] font-medium text-muted-strong">
                  Fixed releases: {module.fixed_versions.join(', ')}
                </p>
              ) : null}

              <div className="mt-5 flex items-center justify-between border-t border-line pt-3.5">
                <span className="text-[0.72rem] font-semibold text-muted">
                  {module.checks} check{module.checks === 1 ? '' : 's'}
                </span>
                <span className="flex items-center gap-1.5 text-[0.68rem] font-bold tracking-[0.04em] text-muted-strong">
                  <Dot severity={module.severity} />
                  {module.severity}
                </span>
              </div>
            </article>
          );
        })}
      </div>

      <p className="mt-6 text-[0.78rem] font-medium text-muted">
        All modules are bounded. An authorized target is required.
      </p>
    </div>
  );
}