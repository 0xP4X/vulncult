export const CONSENT_VERSION = '2026-10-23';
const STORAGE_KEY = 'vulncult.consent.v1';

export type ConsentChoice = 'analytics' | 'essential';

interface StoredConsent {
  version: string;
  choice: ConsentChoice;
  decidedAt: string;
}

export function readConsent(): ConsentChoice | null {
  try {
    const raw = window.localStorage.getItem(STORAGE_KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw) as Partial<StoredConsent>;
    if (parsed.version !== CONSENT_VERSION) return null;
    return parsed.choice === 'analytics' || parsed.choice === 'essential' ? parsed.choice : null;
  } catch {
    return null;
  }
}

export function writeConsent(choice: ConsentChoice) {
  const record: StoredConsent = {
    version: CONSENT_VERSION,
    choice,
    decidedAt: new Date().toISOString(),
  };
  window.localStorage.setItem(STORAGE_KEY, JSON.stringify(record));
  window.dispatchEvent(new CustomEvent('vulncult-consent', { detail: choice }));
}

export function analyticsAllowed() {
  return readConsent() === 'analytics';
}
