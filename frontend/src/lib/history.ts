import type { Run, RunListItem } from './types';

const STORAGE_KEY = 'vulncult.runs.v1';
const MAX_ENTRIES = 50;

function canStore() {
  try {
    const probe = '__vulncult_probe__';
    window.localStorage.setItem(probe, '1');
    window.localStorage.removeItem(probe);
    return true;
  } catch {
    return false;
  }
}

export function readLocalRuns(): RunListItem[] {
  if (!canStore()) return [];
  try {
    const raw = window.localStorage.getItem(STORAGE_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw) as unknown;
    if (!Array.isArray(parsed)) return [];
    return parsed
      .filter((item): item is RunListItem => {
        return Boolean(
          item &&
            typeof item === 'object' &&
            typeof (item as RunListItem).id === 'string' &&
            typeof (item as RunListItem).target === 'string' &&
            typeof (item as RunListItem).created_at === 'string',
        );
      })
      .sort((a, b) => b.created_at.localeCompare(a.created_at))
      .slice(0, MAX_ENTRIES);
  } catch {
    return [];
  }
}

export function saveRunLocally(run: Run) {
  if (!canStore()) return;
  const entry: RunListItem = {
    id: run.id,
    created_at: run.created_at,
    target: run.target,
    profile: run.profile,
    modules: run.modules,
    risk: run.summary?.risk,
    headline: run.summary?.headline,
    findings: run.summary?.counts?.findings,
  };
  const next = [entry, ...readLocalRuns().filter((item) => item.id !== run.id)].slice(
    0,
    MAX_ENTRIES,
  );
  try {
    window.localStorage.setItem(STORAGE_KEY, JSON.stringify(next));
  } catch {
    /* Storage can be unavailable or full; the report link is still current. */
  }
}

export function clearLocalRuns() {
  if (!canStore()) return;
  try {
    window.localStorage.removeItem(STORAGE_KEY);
  } catch {
    /* Nothing else to do. */
  }
}
