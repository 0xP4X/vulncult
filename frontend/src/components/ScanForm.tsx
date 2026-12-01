import { useId, useMemo, useState, type FormEvent } from 'react';
import { Link } from 'react-router-dom';
import type { ScanProfile, VerifyPayload } from '../lib/types';
import { cn } from '../lib/utils';
import { Button } from './ui/Button';

export interface ProfileMeta {
  name: string;
  summary: string;
}

export const profileMeta: Record<ScanProfile, ProfileMeta> = {
  free: { name: 'Free check', summary: 'Security headers and cookie flags' },
  full: { name: 'Full assessment', summary: 'Every module across web, transport, exposure, edge, email and runtime' },
  web: { name: 'Web application', summary: 'Headers, cookies, CORS, CSP, leakage and caching' },
  transport: { name: 'Transport & TLS', summary: 'Certificates, HSTS and redirect chains' },
  exposure: { name: 'Exposure', summary: 'Sensitive files, robots.txt, APIs and source maps' },
  email: { name: 'Email authentication', summary: 'SPF, DKIM and DMARC records' },
  edge: { name: 'Edge & CDN', summary: 'CDN, reverse proxy and WAF detection' },
  infrastructure: { name: 'Infrastructure', summary: 'Methods, disclosure, TLS and exposed files' },
  php: { name: 'PHP runtime', summary: 'PHP2Shell CVEs and deployment checks' },
};

const primaryProfiles: ScanProfile[] = ['free', 'full'];
const focusedProfiles: ScanProfile[] = ['web', 'transport', 'exposure', 'email', 'edge', 'infrastructure', 'php'];

/** Module counts shown when the catalog has not loaded. `full` is the marketed 27. */
const fallbackCounts: Partial<Record<ScanProfile, number>> = {
  free: 2,
  full: 27,
  web: 20,
  transport: 3,
  exposure: 6,
  email: 1,
  edge: 1,
  infrastructure: 5,
  php: 1,
};

interface ParsedTarget {
  url: string;
  host: string;
  insecure: boolean;
  assumedScheme: boolean;
}

/** Accepts "example.com", "https://example.com/app" etc. Returns null when unusable. */
export function parseTarget(input: string): ParsedTarget | null {
  const raw = input.trim();
  if (!raw) return null;
  const hasScheme = /^[a-z][a-z0-9+.-]*:\/\//i.test(raw);
  try {
    const url = new URL(hasScheme ? raw : `https://${raw}`);
    if (url.protocol !== 'http:' && url.protocol !== 'https:') return null;
    const host = url.hostname;
    if (!host || (!host.includes('.') && host !== 'localhost')) return null;
    return { url: url.toString().replace(/\/$/, url.pathname === '/' ? '' : '/'), host, insecure: url.protocol === 'http:', assumedScheme: !hasScheme };
  } catch {
    return null;
  }
}

interface ScanFormProps {
  onRun: (payload: VerifyPayload) => void;
  /** Profiles the account can run. Others are shown locked. */
  allowed: ScanProfile[];
  /** Module ids per profile from /api/modules, used for counts. */
  catalogProfiles?: Record<string, string[]>;
  initialTarget?: string;
  initialProfile?: ScanProfile;
  busy?: boolean;
}

export function ScanForm({ onRun, allowed, catalogProfiles, initialTarget = '', initialProfile, busy }: ScanFormProps) {
  const uid = useId();
  const [target, setTarget] = useState(initialTarget);
  const [touched, setTouched] = useState(false);
  const [profile, setProfile] = useState<ScanProfile>(
    initialProfile && allowed.includes(initialProfile) ? initialProfile : allowed[0] ?? 'free',
  );
  const [authorized, setAuthorized] = useState(false);
  const [lockedNote, setLockedNote] = useState<ScanProfile | null>(null);
  const [submitted, setSubmitted] = useState(false);
  const [showFocused, setShowFocused] = useState(focusedProfiles.includes(initialProfile as ScanProfile));

  const parsed = useMemo(() => parseTarget(target), [target]);
  const targetError =
    (touched || submitted) && target.trim() && !parsed
      ? 'Enter a domain or URL, like example.com or https://app.example.com.'
      : submitted && !target.trim()
        ? 'Enter the site you want to assess.'
        : null;
  const authError = submitted && !authorized ? 'Confirm you are authorized before the assessment can start.' : null;

  function countFor(p: ScanProfile) {
    if (p === 'full') return fallbackCounts.full ?? 27;
    return catalogProfiles?.[p]?.length ?? fallbackCounts[p] ?? 0;
  }

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setSubmitted(true);
    if (!parsed || !authorized) {
      const firstInvalid = !parsed ? `${uid}-target` : `${uid}-auth`;
      document.getElementById(firstInvalid)?.focus();
      return;
    }
    onRun({ target: parsed.url, profile, path: '/', probe_path: '/', authorized: true });
  }

  const runLabel =
    profile === 'free'
      ? 'Run free check'
      : profile === 'full'
        ? `Run full assessment`
        : `Run ${profileMeta[profile].name.toLowerCase()} checks`;

  // Paid accounts run full and focused profiles; the free check is the
  // anonymous/free path, so it is not offered to them as a locked option.
  const primary = allowed.includes('free') || !allowed.includes('full') ? primaryProfiles : (['full'] as ScanProfile[]);
  const focusedSelected = focusedProfiles.includes(profile);

  return (
    <form onSubmit={submit} noValidate className="space-y-5">
      {/* Target */}
      <div>
        <label htmlFor={`${uid}-target`} className="block text-[0.8rem] font-medium text-ink">
          Site to assess
        </label>
        <div
          className={cn(
            'mt-1.5 flex h-12 items-center gap-2.5 rounded-sm border bg-surface px-3.5 transition focus-within:ring-2',
            targetError
              ? 'border-[var(--severity-critical)] focus-within:ring-[color-mix(in_srgb,var(--severity-critical)_18%,transparent)]'
              : 'border-line focus-within:border-brand-400 focus-within:ring-brand-500/15',
          )}
        >
          <GlobeIcon />
          <input
            id={`${uid}-target`}
            type="text"
            inputMode="url"
            value={target}
            onChange={(event) => setTarget(event.target.value)}
            onBlur={() => setTouched(true)}
            placeholder="example.com"
            autoComplete="url"
            autoCapitalize="off"
            spellCheck={false}
            aria-invalid={Boolean(targetError)}
            aria-describedby={`${uid}-target-hint`}
            className="h-full w-full bg-transparent text-[0.92rem] text-ink outline-none placeholder:text-muted/60"
          />
        </div>
        <p id={`${uid}-target-hint`} className="mt-1.5 min-h-5 text-[0.75rem] leading-5" aria-live="polite">
          {targetError ? (
            <span className="text-[var(--severity-critical)]">{targetError}</span>
          ) : parsed ? (
            parsed.insecure ? (
              <span className="text-[var(--severity-medium)]">
                Plain HTTP. Transport checks will report that traffic to {parsed.host} is not encrypted.
              </span>
            ) : (
              <span className="text-muted">
                Will assess <span className="font-mono text-muted-strong">{parsed.url}</span>
                {parsed.assumedScheme ? ' (https added)' : ''}
              </span>
            )
          ) : (
            <span className="text-muted">A domain or full URL. Only public, externally reachable sites.</span>
          )}
        </p>
      </div>

      {/* Profile */}
      <fieldset>
        <legend className="text-[0.8rem] font-medium text-ink">What to check</legend>
        <div className={cn('mt-1.5 grid gap-2', primary.length > 1 && 'sm:grid-cols-2')}>
          {primary.map((p) => (
            <ProfileOption
              key={p}
              value={p}
              size="lg"
              name={`${uid}-profile`}
              locked={!allowed.includes(p)}
              selected={profile === p}
              count={countFor(p)}
              onSelect={() => {
                setProfile(p);
                setLockedNote(null);
              }}
              onLocked={() => setLockedNote(p)}
            />
          ))}
        </div>

        <button
          type="button"
          onClick={() => setShowFocused((v) => !v)}
          aria-expanded={showFocused}
          className="mt-2 inline-flex items-center gap-1.5 text-[0.75rem] font-medium text-muted transition hover:text-ink"
        >
          <span className={cn('inline-block transition-transform', showFocused && 'rotate-90')} aria-hidden="true">
            ›
          </span>
          {focusedSelected && !showFocused
            ? `Focused profile: ${profileMeta[profile].name}`
            : `Focused profiles (${focusedProfiles.length})`}
        </button>
        {showFocused ? (
          <div className="mt-2 grid gap-2 sm:grid-cols-2 lg:grid-cols-3">
            {focusedProfiles.map((p) => (
              <ProfileOption
              key={p}
              value={p}
              size="sm"
              name={`${uid}-profile`}
              locked={!allowed.includes(p)}
              selected={profile === p}
              count={countFor(p)}
              onSelect={() => {
                setProfile(p);
                setLockedNote(null);
              }}
              onLocked={() => setLockedNote(p)}
            />
            ))}
          </div>
        ) : null}

        {lockedNote ? (
          <p className="mt-2 rounded-sm border border-line bg-surface-soft/70 px-3 py-2 text-[0.75rem] leading-5 text-muted" role="status">
            {profileMeta[lockedNote].name} is part of Business, along with full evidence and exports.{' '}
            <Link to="/pricing" className="font-semibold text-brand-600 hover:underline dark:text-brand-400">
              Compare plans
            </Link>
          </p>
        ) : null}
      </fieldset>

      {/* Authorization + submit */}
      <div className="flex flex-col gap-3 border-t border-line pt-4 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <label className="flex cursor-pointer items-start gap-2.5 text-[0.8rem] leading-5 text-muted-strong">
            <input
              id={`${uid}-auth`}
              type="checkbox"
              checked={authorized}
              onChange={(event) => setAuthorized(event.target.checked)}
              aria-invalid={Boolean(authError)}
              aria-describedby={authError ? `${uid}-auth-error` : undefined}
              className="mt-0.5 h-4 w-4 shrink-0 cursor-pointer rounded-sm border-line accent-brand-500"
            />
            <span>
              I own <span className="font-medium text-ink">{parsed?.host ?? 'this site'}</span> or have written
              permission to assess it.{' '}
              <Link to="/docs/responsible-use" className="whitespace-nowrap text-brand-600 hover:underline dark:text-brand-400">
                What counts?
              </Link>
            </span>
          </label>
          {authError ? (
            <p id={`${uid}-auth-error`} className="ml-6.5 mt-1 text-[0.75rem] text-[var(--severity-critical)]">
              {authError}
            </p>
          ) : null}
        </div>
        <Button type="submit" size="md" disabled={busy} className="shrink-0">
          {runLabel}
        </Button>
      </div>
    </form>
  );
}

function ProfileOption({
value,
size,
name,
locked,
selected,
count,
onSelect,
onLocked,
}: {
value: ScanProfile;
size: 'lg' | 'sm';
name: string;
locked: boolean;
selected: boolean;
count: number;
onSelect: () => void;
onLocked: () => void;
}) {
  return (
    <label
      className={cn(
        'relative flex cursor-pointer flex-col rounded-sm border text-left transition-colors',
        size === 'lg' ? 'px-3.5 py-3' : 'px-3 py-2.5',
        selected
          ? 'border-brand-500 bg-brand-50/70 ring-1 ring-brand-500/25 dark:bg-brand-500/[0.08]'
          : 'border-line bg-surface hover:border-line-strong',
        locked && 'cursor-help',
      )}
    >
      <input
        type="radio"
        name={name}
        value={value}
        checked={selected}
        aria-disabled={locked}
        onChange={() => (locked ? onLocked() : onSelect())}
        className="sr-only"
      />
      <span className="flex items-center justify-between gap-2">
        <span className={cn('font-semibold text-ink', size === 'lg' ? 'text-[0.85rem]' : 'text-[0.78rem]', locked && 'text-muted-strong')}>
          {profileMeta[value].name}
        </span>
        {locked ? (
          <span className="inline-flex items-center gap-1 text-[0.68rem] font-semibold text-muted">
            <LockIcon />
            Business
          </span>
        ) : (
          <span
            className={cn(
              'flex size-4 shrink-0 items-center justify-center rounded-full border',
              selected ? 'border-brand-500 bg-brand-500' : 'border-line-strong',
            )}
            aria-hidden="true"
          >
            {selected ? <span className="size-1.5 rounded-full bg-white" /> : null}
          </span>
        )}
      </span>
      <span className={cn('mt-0.5 text-muted', size === 'lg' ? 'text-[0.75rem] leading-5' : 'text-[0.7rem] leading-4')}>
        {size === 'lg' ? profileMeta[value].summary : null}
        {size === 'lg' ? ' ' : null}
        <span className="whitespace-nowrap font-medium text-muted-strong">
          {count} {count === 1 ? 'module' : 'modules'}
        </span>
      </span>
    </label>
  );
}

function GlobeIcon() {
  return (
    <svg viewBox="0 0 16 16" className="size-4 shrink-0 text-muted" fill="none" stroke="currentColor" strokeWidth="1.3" aria-hidden="true">
      <circle cx="8" cy="8" r="6.25" />
      <path d="M1.75 8h12.5M8 1.75c1.8 1.9 2.6 3.9 2.6 6.25S9.8 12.35 8 14.25C6.2 12.35 5.4 10.35 5.4 8S6.2 3.65 8 1.75z" />
    </svg>
  );
}

function LockIcon() {
  return (
    <svg viewBox="0 0 12 12" className="size-3" fill="none" stroke="currentColor" strokeWidth="1.3" aria-hidden="true">
      <rect x="2.25" y="5.25" width="7.5" height="5" rx="1" />
      <path d="M4 5.25V3.75a2 2 0 0 1 4 0v1.5" />
    </svg>
  );
}
