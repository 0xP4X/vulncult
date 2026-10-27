import { useEffect, useRef, useState } from 'react';
import { Link } from 'react-router-dom';
import { Check, Cookie, X } from '@phosphor-icons/react';
import { api } from '../lib/api';
import { readConsent, writeConsent, type ConsentChoice } from '../lib/consent';
import { cn } from '../lib/utils';

export function CookieConsent() {
  const [open, setOpen] = useState(() => readConsent() === null);
  const [saving, setSaving] = useState(false);
  const panel = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const stored = readConsent();
    if (stored) {
      void api.consent(stored === 'analytics').catch(() => {
        /* The choice still remains in local storage; the banner can be reopened. */
      });
    }
    function openSettings() {
      setOpen(true);
      window.requestAnimationFrame(() => panel.current?.focus());
    }
    window.addEventListener('vulncult-open-consent', openSettings);
    return () => window.removeEventListener('vulncult-open-consent', openSettings);
  }, []);

  async function decide(value: ConsentChoice) {
    setSaving(true);
    try {
      await api.consent(value === 'analytics');
    } catch {
      /* Keep the local choice so the user can retry from Cookie settings. */
    } finally {
      writeConsent(value);
      setSaving(false);
      setOpen(false);
    }
  }

  if (!open) return null;

  return (
    <div className="fixed inset-x-0 bottom-0 z-[70] px-3 pb-3 sm:px-5 sm:pb-5">
      <div
        ref={panel}
        tabIndex={-1}
        role="dialog"
        aria-modal="false"
        aria-labelledby="cookie-title"
        aria-describedby="cookie-copy"
        className="mx-auto max-w-4xl rounded-md border border-line bg-surface p-4 shadow-float outline-none sm:p-5"
      >
        <div className="flex flex-col gap-4 sm:flex-row sm:items-start sm:gap-5">
          <span className="flex h-10 w-10 shrink-0 items-center justify-center rounded bg-brand-50 text-brand-600 dark:bg-white/5 dark:text-brand-300">
            <Cookie className="h-5 w-5" aria-hidden="true" />
          </span>
          <div className="min-w-0 flex-1">
            <h2 id="cookie-title" className="text-sm font-bold text-ink">
              Your privacy choice
            </h2>
            <p id="cookie-copy" className="mt-1 text-[0.8rem] leading-6 text-muted">
              Essential cookies keep the site secure and remember your choice. Optional analytics
              uses a first-party identifier and stays off until you accept. You can change this
              later in Cookie settings.{' '}
              <Link
                to="/legal/cookies"
                className="font-semibold text-brand-600 underline underline-offset-2 hover:text-brand-700 dark:text-brand-400"
              >
                Read the Cookie Policy
              </Link>
              .
            </p>
          </div>
        </div>
        <div className="mt-4 flex flex-col-reverse gap-2 sm:flex-row sm:justify-end">
          <button
            type="button"
            onClick={() => void decide('essential')}
            disabled={saving}
            className={cn(
              'inline-flex h-10 items-center justify-center gap-2 rounded border border-line bg-surface px-4 text-[0.78rem] font-semibold text-muted-strong transition hover:bg-surface-soft disabled:opacity-60',
            )}
          >
            <X className="h-4 w-4" aria-hidden="true" />
            Essential only
          </button>
          <button
            type="button"
            onClick={() => void decide('analytics')}
            disabled={saving}
            className="inline-flex h-10 items-center justify-center gap-2 rounded bg-brand-500 px-4 text-[0.78rem] font-semibold text-white transition hover:bg-brand-600 disabled:opacity-60"
          >
            <Check className="h-4 w-4" aria-hidden="true" />
            {saving ? 'Saving…' : 'Accept analytics'}
          </button>
        </div>
      </div>
    </div>
  );
}

export function openCookieSettings() {
  window.dispatchEvent(new Event('vulncult-open-consent'));
}
