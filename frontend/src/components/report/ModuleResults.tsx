import type { Check, Severity } from '../../lib/types';
import { ModuleRing, type RingNode } from '../graphics/ModuleRing';

const severityRank: Record<Severity, number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
const severityColor: Record<Severity, string> = {
  critical: 'var(--severity-critical)',
  high: 'var(--severity-high)',
  medium: 'var(--severity-medium)',
  low: 'var(--severity-low)',
  info: 'var(--severity-info)',
};

type Outcome = 'issue' | 'pass' | 'neutral' | 'hidden';

interface ModuleResult {
  id: string;
  name: string;
  outcome: Outcome;
  worst?: Severity;
  issues: number;
  checks: number;
}

export function summariseModules(checks: Check[]): ModuleResult[] {
  const byModule = new Map<string, ModuleResult>();
  for (const check of checks) {
    const key = check.module || 'other';
    const entry =
      byModule.get(key) ??
      ({ id: key, name: check.module_name || key, outcome: 'neutral', issues: 0, checks: 0 } as ModuleResult);
    entry.checks += 1;
    if (['fail', 'confirmed', 'warn'].includes(check.status)) {
      entry.issues += 1;
      entry.outcome = 'issue';
      if (!entry.worst || severityRank[check.severity] < severityRank[entry.worst]) entry.worst = check.severity;
    } else if (check.status === 'pass' && entry.outcome === 'neutral') {
      entry.outcome = 'pass';
    }
    byModule.set(key, entry);
  }
  return [...byModule.values()];
}

/**
 * The scan ring, frozen at the end of the run: one node per module that ran,
 * coloured by its worst result. It is the same ring the live scan and the
 * homepage draw, so the report reads as the end of that story.
 */
export function ModuleResults({
  checks,
  moduleIds,
  onShowFindings,
}: {
  checks: Check[];
  /** The run's module list; when given, the ring shows exactly these. */
  moduleIds?: string[];
  onShowFindings: () => void;
}) {
  const known = moduleIds?.length ? new Set(moduleIds) : null;
  const seen = summariseModules(checks).filter((m) => !known || known.has(m.id));
  // Modules that ran but whose checks are not in this report (preview) still
  // belong on the ring, drawn as hidden rather than dropped.
  const hiddenIds = (moduleIds ?? []).filter((id) => !seen.some((m) => m.id === id));
  const modules: ModuleResult[] = [
    ...seen,
    ...hiddenIds.map((id) => ({ id, name: id, outcome: 'hidden' as Outcome, issues: 0, checks: 0 })),
  ];
  const hidden = hiddenIds.length;
  const withIssues = modules
    .filter((m) => m.outcome === 'issue')
    .sort((a, b) => severityRank[a.worst ?? 'info'] - severityRank[b.worst ?? 'info'] || b.issues - a.issues);
  const passed = modules.filter((m) => m.outcome === 'pass').length;
  const neutral = modules.length - passed - withIssues.length - hidden;

  const nodes: RingNode[] = modules.map((m) => ({
    key: m.id,
    short: m.id.replace(/_.*/, '').slice(0, 4).toUpperCase(),
    state: m.outcome === 'hidden' ? 'idle' : 'done',
    color: m.outcome === 'issue' ? severityColor[m.worst ?? 'info'] : m.outcome === 'pass' ? 'var(--status-pass)' : 'var(--line-strong)',
    mark: m.outcome === 'issue' ? 'alert' : m.outcome === 'pass' ? 'check' : 'none',
  }));

  return (
    <div className="grid items-center gap-6 sm:grid-cols-[minmax(0,1fr)_minmax(0,13rem)]">
      <div
        className="sm:order-2"
        role="img"
        aria-label={`${modules.length} modules: ${withIssues.length} with findings, ${passed} passed, ${neutral} informational`}
      >
        <ModuleRing nodes={nodes} className="mx-auto max-w-[13rem]" />
      </div>
      <div className="min-w-0 sm:order-1">
        <p className="text-[0.85rem] font-semibold text-ink">
          {modules.length} {modules.length === 1 ? 'module' : 'modules'} ran
        </p>
        <ul className="mt-2 flex flex-wrap gap-x-4 gap-y-1 text-[0.75rem] text-muted">
          <li className="inline-flex items-center gap-1.5">
            <span className="size-2 rounded-full bg-[var(--severity-high)]" aria-hidden="true" />
            {withIssues.length} with findings
          </li>
          <li className="inline-flex items-center gap-1.5">
            <span className="size-2 rounded-full bg-[var(--status-pass)]" aria-hidden="true" />
            {passed} passed
          </li>
          {hidden ? (
            <li className="inline-flex items-center gap-1.5">
              <span className="size-2 rounded-full border border-line-strong" aria-hidden="true" />
              {hidden} not shown in preview
            </li>
          ) : null}
          {neutral ? (
            <li className="inline-flex items-center gap-1.5">
              <span className="size-2 rounded-full bg-[var(--line-strong)]" aria-hidden="true" />
              {neutral} informational
            </li>
          ) : null}
        </ul>
        {withIssues.length ? (
          <ul className="mt-4 divide-y divide-line border-y border-line">
            {withIssues.slice(0, 5).map((m) => (
              <li key={m.id}>
                <button
                  type="button"
                  onClick={onShowFindings}
                  className="flex w-full items-center gap-3 py-2 text-left text-[0.8rem] transition hover:text-brand-600"
                >
                  <span className="size-2 shrink-0 rounded-full" style={{ background: severityColor[m.worst ?? 'info'] }} aria-hidden="true" />
                  <span className="min-w-0 flex-1 truncate font-medium text-ink">{m.name}</span>
                  <span className="shrink-0 text-[0.74rem] text-muted">
                    {m.issues} {m.issues === 1 ? 'issue' : 'issues'}, worst {m.worst}
                  </span>
                </button>
              </li>
            ))}
          </ul>
        ) : (
          <p className="mt-4 text-[0.8rem] text-muted">No module reported a warning or failure.</p>
        )}
      </div>
    </div>
  );
}
