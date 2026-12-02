import { useEffect, useId, useRef, useState } from 'react';
import { Link } from 'react-router-dom';
import { ChartBar, Cookie, LockSimple, X } from '@phosphor-icons/react';
import { api } from '../lib/api';
import { readConsent, readConsentRecord, writeConsent, type ConsentChoice } from '../lib/consent';
import { cn, formatDate } from '../lib/utils';
import { Button } from './ui/Button';

type View = 'closed' | 'banner' | 'settings';

/**
 * Cookie consent.
 * - First visit: a compact card with two equal choices and "Customize".
 * - "Cookie settings" (footer) or Customize: a dialog showing each category,
 *   the current choice and when it was made. Escape, the close button or a
 *   click outside cancel without changing anything; focus returns to where
 *   it was.
 */
export function CookieConsent() {
  const [view, setView] = useState<View>(() => (readConsent() === null ? 'banner' : 'closed'));
  const [analytics, setAnalytics] = useState(() => readConsent() === 'analytics');
  const [saving, setSaving] = useState(false);
  const [saved, setSaved] = useState<string | null>(null);
  const returnFocus = useRef<HTMLElement | null>(null);
  const dialog = useRef<HTMLDivElement>(null);
  const titleId = useId();

  // Re-send a stored choice so the server-side analytics flag matches it.
  useEffect(() => {
    const stored = readConsent();
    if (stored) void api.consent(stored === 'analytics').catch(() => undefined);
  }, []);

  useEffect(() => {
    function openSettings() {
      returnFocus.current = document.activeElement as HTMLElement | null;
      setAnalytics(readConsent() === 'analytics');
      setSaved(null);
      setView('settings');
    }
    window.addEventListener('vulncult-open-consent', openSettings);
    return () => window.removeEventListener('vulncult-open-consent', openSettings);
  }, []);

  useEffect(() => {
    if (view !== 'settings') return;
    const node = dialog.current;
    window.requestAnimationFrame(() => node?.querySelector<HTMLElement>('[data-autofocus]')?.focus());
    function onKey(event: KeyboardEvent) {
      if (event.key === 'Escape') {
        event.preventDefault();
        close();
      }
      if (event.key === 'Tab' && node) {
        const focusable = [...node.querySelectorAll<HTMLElement>('button, a[href], input')].filter((el) => !el.hasAttribute('disabled'));
        if (!focusable.length) return;
        const first = focusable[0];
        const last = focusable[focusable.length - 1];
        if (event.shiftKey && document.activeElement === first) {
          event.preventDefault();
          last.focus();
        } else if (!event.shiftKey && document.activeElement === last) {
          event.preventDefault();
          first.focus();
        }
      }
    }
    document.addEventListener('keydown', onKey);
    const previousOverflow = document.body.style.overflow;
    document.body.style.overflow = 'hidden';
    return () => {
      document.removeEventListener('keydown', onKey);
      document.body.style.overflow = previousOverflow;
    };
    // close is stable enough for this effect's lifetime
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [view]);

  function close() {
    // Cancelling settings on a first visit returns to the banner: a choice is still needed.
    setView(readConsent() === null ? 'banner' : 'closed');
    window.requestAnimationFrame(() => returnFocus.current?.focus?.());
  }

  async function decide(choice: ConsentChoice, fromSettings = false) {
    setSaving(true);
    try {
      await api.consent(choice === 'analytics');
    } catch {
      /* The local choice still applies; the server flag is re-sent on the next visit. */
    } finally {
      writeConsent(choice);
      setAnalytics(choice === 'analytics');
      setSaving(false);
      if (fromSettings) {
        setSaved(choice === 'analytics' ? 'Saved. Analytics is on.' : 'Saved. Only essential cookies are used.');
        window.setTimeout(() => {
          setView('closed');
          returnFocus.current?.focus?.();
        }, 900);
      } else {
        setView('closed');
      }
    }
  }

  if (view === 'closed') return null;

  if (view === 'banner') {
    return (
      <div className="fixed inset-x-3 bottom-3 z-[70] sm:inset-x-auto sm:bottom-5 sm:left-5 sm:w-[24rem]">
        <section
          role="region"
          aria-labelledby={titleId}
          className="rounded-md border border-line bg-surface p-4 shadow-float"
        >
          <div className="flex items-start gap-3">
            <span className="flex size-9 shrink-0 items-center justify-center rounded-full bg-brand-50 text-brand-600 dark:bg-brand-500/15 dark:text-brand-300">
              <Cookie size={20} weight="duotone" aria-hidden="true" />
            </span>
            <div className="min-w-0">
              <h2 id={titleId} className="text-[0.88rem] font-semibold text-ink">
                Cookies on VulnCult
              </h2>
              <p className="mt-1 text-[0.78rem] leading-5 text-muted">
                We use essential cookies to keep you signed in and secure. Analytics is optional and stays off unless
                you allow it.
              </p>
            </div>
          </div>
          <div className="mt-4 grid grid-cols-2 gap-2">
            <Button variant="secondary" size="sm" disabled={saving} onClick={() => void decide('essential')}>
              Essential only
            </Button>
            <Button variant="secondary" size="sm" disabled={saving} onClick={() => void decide('analytics')}>
              Allow analytics
            </Button>
          </div>
          <div className="mt-2.5 flex items-center justify-between text-[0.74rem]">
            <button
              type="button"
              onClick={() => {
                returnFocus.current = document.activeElement as HTMLElement | null;
                setView('settings');
              }}
              className="font-medium text-brand-600 hover:underline dark:text-brand-400"
            >
              Customize
            </button>
            <Link to="/legal/cookies" className="text-muted hover:text-ink">
              Cookie Policy
            </Link>
          </div>
        </section>
      </div>
    );
  }

  const record = readConsentRecord();

  return (
    <div className="fixed inset-0 z-[80] flex items-end justify-center bg-[color-mix(in_srgb,var(--navy-900)_45%,transparent)] p-3 sm:items-center sm:p-6" onMouseDown={(e) => e.target === e.currentTarget && close()}>
      <div
        ref={dialog}
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        className="w-full max-w-lg overflow-hidden rounded-md border border-line bg-surface shadow-float"
      >
        <div className="flex items-start justify-between gap-3 border-b border-line px-5 py-4">
          <div>
            <h2 id={titleId} className="text-[1rem] font-semibold text-ink">
              Cookie settings
            </h2>
            <p className="mt-0.5 text-[0.76rem] text-muted">
              {record
                ? `Your choice: ${record.choice === 'analytics' ? 'essential and analytics' : 'essential only'}${record.decidedAt ? `, set ${formatDate(record.decidedAt)}` : ''}.`
                : 'You have not chosen yet.'}
            </p>
          </div>
          <button
            type="button"
            onClick={close}
            aria-label="Close cookie settings"
            className="flex size-8 shrink-0 items-center justify-center rounded-sm text-muted transition hover:bg-surface-soft hover:text-ink"
          >
            <X size={16} aria-hidden="true" />
          </button>
        </div>

        <ul className="divide-y divide-line">
          <li className="flex gap-3 px-5 py-4">
            <span className="mt-0.5 flex size-8 shrink-0 items-center justify-center rounded-full bg-surface-soft text-muted-strong">
              <LockSimple size={16} weight="duotone" aria-hidden="true" />
            </span>
            <div className="min-w-0 flex-1">
              <div className="flex items-center justify-between gap-3">
                <p className="text-[0.85rem] font-semibold text-ink">Essential</p>
                <span className="rounded-sm bg-surface-soft px-2 py-0.5 text-[0.7rem] font-semibold text-muted-strong">Always on</span>
              </div>
              <p className="mt-1 text-[0.76rem] leading-5 text-muted">
                Your sign-in session, protection against cross-site request forgery, and this cookie choice. The site
                cannot work without them.
              </p>
            </div>
          </li>
          <li className="flex gap-3 px-5 py-4">
            <span className="mt-0.5 flex size-8 shrink-0 items-center justify-center rounded-full bg-brand-50 text-brand-600 dark:bg-brand-500/15 dark:text-brand-300">
              <ChartBar size={16} weight="duotone" aria-hidden="true" />
            </span>
            <div className="min-w-0 flex-1">
              <div className="flex items-center justify-between gap-3">
                <label htmlFor={`${titleId}-analytics`} className="text-[0.85rem] font-semibold text-ink">
                  Analytics
                </label>
                <Switch id={`${titleId}-analytics`} checked={analytics} onChange={setAnalytics} autoFocus />
              </div>
              <p className="mt-1 text-[0.76rem] leading-5 text-muted">
                Records page visits and product events with a salted, first-party identifier so we can see what helps. No raw IP
                addresses, no advertising and no third-party trackers.
              </p>
            </div>
          </li>
        </ul>

        <div className="flex flex-col gap-3 border-t border-line bg-surface-soft/50 px-5 py-3.5 sm:flex-row sm:items-center sm:justify-between">
          <p className="text-[0.74rem] text-muted" aria-live="polite">
            {saved ?? (
              <Link to="/legal/cookies" onClick={close} className="hover:text-ink hover:underline">
                Read the Cookie Policy
              </Link>
            )}
          </p>
          <div className="flex gap-2">
            <Button variant="ghost" size="sm" onClick={close} disabled={saving}>
              Cancel
            </Button>
            <Button size="sm" disabled={saving || Boolean(saved)} onClick={() => void decide(analytics ? 'analytics' : 'essential', true)}>
              {saving ? 'Saving…' : 'Save choices'}
            </Button>
          </div>
        </div>
      </div>
    </div>
  );
}

function Switch({
  id,
  checked,
  onChange,
  autoFocus,
}: {
  id: string;
  checked: boolean;
  onChange: (value: boolean) => void;
  autoFocus?: boolean;
}) {
  return (
    <button
      id={id}
      type="button"
      role="switch"
      aria-checked={checked}
      data-autofocus={autoFocus ? '' : undefined}
      onClick={() => onChange(!checked)}
      className={cn(
        'relative inline-flex h-6 w-11 shrink-0 items-center rounded-full border transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand-500/40',
        checked ? 'border-brand-500 bg-brand-500' : 'border-line-strong bg-surface-soft',
      )}
    >
      <span
        className={cn(
          'inline-block size-4 rounded-full bg-white shadow-sm transition-transform',
          checked ? 'translate-x-[22px]' : 'translate-x-[3px]',
        )}
      />
      <span className="sr-only">{checked ? 'On' : 'Off'}</span>
    </button>
  );
}

export function openCookieSettings() {
  window.dispatchEvent(new Event('vulncult-open-consent'));
}
