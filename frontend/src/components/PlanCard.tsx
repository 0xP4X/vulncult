import type { Plan } from '../lib/types';
import { isExclusion, planPath } from '../lib/plans';
import { cn } from '../lib/utils';
import { ButtonLink } from './ui/Button';
import { IncludedMark, PlanPreview } from './graphics/PlanPreview';

function previewVariant(slug: string) {
  if (slug === 'business') return 'business' as const;
  if (slug === 'enterprise') return 'enterprise' as const;
  return 'free' as const;
}

/**
 * One plan card for the pricing page (full) and the homepage strip
 * (compact: no drawing, first four features).
 */
export function PlanCard({
  plan,
  compact = false,
  onSelect,
}: {
  plan: Plan;
  compact?: boolean;
  onSelect?: () => void;
}) {
  const features = compact ? plan.features.slice(0, 4) : plan.features;
  return (
    <article
      className={cn(
        'relative flex flex-col overflow-hidden rounded-md border bg-surface',
        compact ? 'p-4' : 'p-5',
        plan.featured ? 'border-brand-500 ring-1 ring-brand-500/20' : 'border-line',
      )}
    >
      {compact ? null : (
        <div
          className={cn(
            '-mx-5 -mt-5 mb-5 border-b px-5 pb-3 pt-5',
            plan.featured
              ? 'border-brand-200 bg-brand-50/60 dark:border-brand-500/25 dark:bg-brand-500/[0.07]'
              : 'border-line bg-surface-soft/50',
          )}
        >
          <PlanPreview variant={previewVariant(plan.slug)} className="mx-auto max-w-[17rem]" />
        </div>
      )}
      <div className="flex items-center justify-between gap-3">
        <h3 className="text-[0.875rem] font-semibold text-ink">{plan.name}</h3>
        {plan.badge ? (
          <span className="rounded-sm border border-brand-200 bg-brand-50 px-2 py-0.5 text-[0.6875rem] font-semibold text-brand-700 dark:border-brand-500/30 dark:bg-brand-500/10 dark:text-brand-300">
            {plan.badge}
          </span>
        ) : null}
      </div>
      {compact ? null : <p className="mt-1.5 text-[0.78rem] leading-5 text-muted">{plan.description}</p>}
      <div className="mt-3 flex items-end gap-1">
        <span className={cn('font-display font-semibold leading-none tracking-tight text-ink', compact ? 'text-[1.25rem]' : 'text-[1.5rem]')}>
          {plan.price}
        </span>
        <span className="pb-0.5 text-[0.75rem] font-medium text-muted">{plan.cadence}</span>
      </div>
      <ul className="mt-4 flex-1 space-y-2 border-t border-line pt-4 text-[0.78rem]">
        {features.map((feature) => (
          <li key={feature} className="flex items-start gap-2 leading-5 text-muted">
            <IncludedMark included={!isExclusion(feature)} className="mt-0.5" />
            {feature}
          </li>
        ))}
      </ul>
      <ButtonLink
        to={planPath(plan)}
        variant={plan.featured ? 'primary' : 'secondary'}
        size="sm"
        className="mt-5 w-full"
        onClick={onSelect}
      >
        {plan.cta_label}
      </ButtonLink>
    </article>
  );
}
