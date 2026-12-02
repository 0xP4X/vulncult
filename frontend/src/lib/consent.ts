export const CONSENT_VERSION = '2026-10-23';
const STORAGE_KEY = 'vulncult.consent.v1';

export type ConsentChoice = 'analytics' | 'essential';

interface StoredConsent {
  version: string;
  choice: ConsentChoice;
  decidedAt: string;
}

/** The stored decision for the current policy version, or null if none (or storage is unavailable). */
export function readConsentRecord(): StoredConsent | null {
  try {
    const raw = window.localStorage.getItem(STORAGE_KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw) as Partial<StoredConsent>;
    if (parsed.version !== CONSENT_VERSION) return null;
    if (parsed.choice !== 'analytics' && parsed.choice !== 'essential') return null;
    return { version: parsed.version, choice: parsed.choice, decidedAt: parsed.decidedAt ?? '' };
  } catch {
    return null;
  }
}

export function readConsent(): ConsentChoice | null {
  return readConsentRecord()?.choice ?? null;
}

export function writeConsent(choice: ConsentChoice) {
  const record: StoredConsent = {
    version: CONSENT_VERSION,
    choice,
    decidedAt: new Date().toISOString(),
  };
  try {
    window.localStorage.setItem(STORAGE_KEY, JSON.stringify(record));
  } catch {
    /* Private mode or blocked storage: the choice applies for this page view only. */
  }
  window.dispatchEvent(new CustomEvent('vulncult-consent', { detail: choice }));
}

export function analyticsAllowed() {
  return readConsent() === 'analytics';
}
