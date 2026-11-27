import { useState, type FormEvent } from 'react';
import { api } from '../lib/api';
import type { ScanProfile, VerifyPayload } from '../lib/types';
import { Button } from './ui/Button';
import { Spinner } from './ui/Spinner';

const profileLabels: Record<string, string> = {
  free: 'Free check (headers + cookies)',
  full: 'Full assessment — all 27 modules',
  web: 'Web application — headers, cookies, CORS, CSP',
  transport: 'Transport & TLS — certificates, HSTS, redirects',
  exposure: 'Exposure & discovery — files, robots, APIs',
  email: 'Email authentication — SPF, DKIM, DMARC',
  edge: 'Edge & CDN — WAF, CDN detection',
  infrastructure: 'Infrastructure — methods, disclosure, tech',
  php: 'PHP runtime — version, CVEs, deployment',
};

const profileDetails: Record<string, string[]> = {
  free: [
    'Security headers analysis (CSP, HSTS, X-Frame-Options)',
    'Cookie security flags (Secure, HttpOnly, SameSite)',
  ],
  full: [
    'Headers, cookies, CORS and CSP analysis',
    'TLS, redirects and transport configuration',
    'Exposed files, discovery and information leakage',
    'Web, infrastructure, email, edge and runtime checks',
  ],
  web: [
    'Security headers and cookie flags',
    'CORS and CSP policy review',
    'Methods, disclosure, directory listing and APIs',
    'Mixed content, integrity and cache controls',
  ],
  transport: [
    'TLS configuration and certificate validation',
    'HSTS policy and preload eligibility',
    'Redirect chain and protocol downgrade checks',
    'Protocol and cipher suite review',
  ],
  exposure: [
    'Sensitive files and configuration exposure',
    'Security.txt, robots.txt and sitemap review',
    'API discovery and source map exposure',
    'Debug and mixed-content checks',
  ],
  email: [
    'SPF record validation',
    'DKIM signature verification',
    'DMARC policy analysis',
  ],
  edge: [
    'CDN detection',
    'WAF fingerprinting',
    'Reverse proxy detection',
  ],
  infrastructure: [
    'HTTP methods and server disclosure',
    'Technology fingerprinting',
    'Exposed files and directory listing',
    'CDN and WAF hints',
  ],
  php: [
    'PHP version detection and CVE matching',
    'Deployment SAPI detection',
    'Session upload_progress and ID exposure checks',
  ],
};

interface ScanFormProps {
  loading: boolean;
  serverError?: string | null;
  onRun: (payload: { target: string; profile: ScanProfile; path: string; probe_path: string; authorized: boolean }) => void;
  profiles?: ScanProfile[];
  initialTarget?: string;
  initialProfile?: ScanProfile;
  variant?: 'default' | 'compact';
}

export function ScanForm({
  loading,
  serverError,
  onRun,
  profiles = ['full', 'web', 'transport', 'exposure', 'email', 'edge', 'infrastructure', 'php'],
  initialTarget = '',
  initialProfile = 'full',
  variant = 'default',
}: ScanFormProps) {
  const [target, setTarget] = useState(initialTarget);
  const [profile, setProfile] = useState<ScanProfile>(
    profiles.includes(initialProfile) ? initialProfile : profiles[0] ?? 'full',
  );
  const [authorized, setAuthorized] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [showProfileDetails, setShowProfileDetails] = useState(false);

  function validate(value: string) {
    try {
      const url = new URL(value);
      if (url.protocol !== 'http:' && url.protocol !== 'https:') {
        return 'Enter a URL that starts with http:// or https://.';
      }
      return null;
    } catch {
      return 'Enter a valid target URL, including http:// or https://.';
    }
  }

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const problem = validate(target.trim());
    if (problem) {
      setError(problem);
      return;
    }
    if (!authorized) {
      setError('Confirm that you are authorized to test this target before scanning.');
      return;
    }
    setError(null);
    onRun({
      target: target.trim(),
      profile,
      path: '/',
      probe_path: '/',
      authorized: true,
    });
  }

  const message = error ?? serverError ?? null;
  const isCompact = variant === 'compact';

  return (
    <form onSubmit={submit} className="mt-6" noValidate>
      <section
        className={`glass-panel ${isCompact ? 'p-4' : 'p-5 sm:p-6'}`}
        aria-labelledby="assessment-form-title"
      >
        <div className="mb-5 flex flex-col gap-1 border-b border-line pb-4 sm:flex-row sm:items-baseline sm:justify-between">
          <div className="border-l-2 border-brand-500 pl-3">
            <p className="text-[0.7rem] font-semibold tracking-[0.08em] text-muted">NEW ASSESSMENT</p>
            <h2 id="assessment-form-title" className="mt-1 text-[1.05rem] font-semibold text-ink">
              Scan a target
            </h2>
          </div>
          <p className="text-[0.75rem] text-muted">Bounded · Non-destructive · Evidence-backed</p>
        </div>

        <div className="grid gap-4 md:grid-cols-[minmax(0,1fr)_minmax(220px,0.72fr)]">
          <div>
            <label htmlFor="target" className="mb-1.5 block text-[0.8rem] font-medium text-ink">
              Target URL
            </label>
            <input
              id="target"
              name="target"
              type="url"
              value={target}
              onChange={(event) => {
                setTarget(event.target.value);
                if (error) setError(null);
              }}
              placeholder="https://example.com"
              aria-label="Target URL"
              aria-invalid={Boolean(message)}
              autoComplete="url"
              spellCheck={false}
              className="h-12 w-full rounded-sm border border-line bg-surface px-3.5 text-[0.9rem] text-ink outline-none placeholder:text-muted/60 transition focus:border-brand-400 focus:ring-2 focus:ring-brand-500/10"
            />
          </div>

          <div>
            <label htmlFor="profile" className="mb-1.5 block text-[0.8rem] font-medium text-ink">
              Scan profile
            </label>
            <select
              id="profile"
              name="profile"
              value={profile}
              onChange={(event) => setProfile(event.target.value as ScanProfile)}
              aria-label="Scan profile"
              className="h-12 w-full cursor-pointer appearance-none rounded-sm border border-line bg-surface px-3.5 text-[0.85rem] font-medium text-ink outline-none transition focus:border-brand-400 focus:ring-2 focus:ring-brand-500/10"
            >
              {profiles.map((value) => (
                <option key={value} value={value}>{profileLabels[value]}</option>
              ))}
            </select>
          </div>
        </div>

        {message ? (
          <p className="mt-3 rounded-sm border border-red-200 bg-red-50 px-3 py-2 text-[0.8rem] font-medium text-red-700 dark:border-red-500/30 dark:bg-red-500/10 dark:text-red-300" role="alert">
            {message}
          </p>
        ) : null}

        <div className="mt-4 flex flex-col gap-3 border-t border-line pt-4 md:flex-row md:items-center md:justify-between">
          <label className="flex cursor-pointer items-start gap-2.5 text-[0.8rem] leading-5 text-muted">
            <input
              type="checkbox"
              checked={authorized}
              onChange={(event) => {
                setAuthorized(event.target.checked);
                if (error) setError(null);
              }}
              className="mt-0.5 h-4 w-4 shrink-0 cursor-pointer rounded-sm border-line accent-brand-500"
            />
            <span>I confirm I am authorized to assess this target.</span>
          </label>

          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => setShowProfileDetails((value) => !value)}
              className="h-9 rounded-sm border border-line bg-surface px-3 text-[0.78rem] font-medium text-muted transition hover:bg-surface-soft hover:text-ink"
            >
              {showProfileDetails ? 'Hide details' : 'Profile details'}
            </button>
            <Button type="submit" size="md" disabled={loading}>
              {loading ? <><Spinner className="h-3.5 w-3.5" /> Running…</> : 'Start assessment'}
            </Button>
          </div>
        </div>

        {showProfileDetails ? (
          <div className="mt-4 border-t border-line pt-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <p className="text-[0.8rem] font-semibold text-ink">What this profile includes</p>
              <p className="font-mono text-[0.7rem] text-muted">
                {String((profileDetails[profile] ?? []).length).padStart(2, '0')} check groups
              </p>
            </div>
            <div className="mt-2 flex h-1.5 overflow-hidden rounded-sm bg-surface-soft" aria-hidden="true">
              {(profileDetails[profile] ?? []).map((item, index) => (
                <span
                  key={item}
                  className="h-full flex-1 border-r border-line last:border-r-0"
                  style={{ backgroundColor: index % 2 === 0 ? 'var(--brand-500)' : 'var(--brand-300)' }}
                />
              ))}
            </div>
            <ul className="mt-3 grid gap-1.5 text-[0.78rem] leading-5 text-muted sm:grid-cols-2">
              {(profileDetails[profile] ?? []).map((item) => (
                <li key={item} className="flex gap-2">
                  <span className="text-muted">—</span>
                  <span>{item}</span>
                </li>
              ))}
            </ul>
          </div>
        ) : null}
      </section>

      <div className="mt-4 grid grid-cols-3 gap-px overflow-hidden rounded-sm border border-line bg-line">
        {[
          ['01', 'Scope'],
          ['02', 'Checks'],
          ['03', 'Report'],
        ].map(([number, title]) => (
          <div key={number} className="bg-surface px-3 py-3 text-center sm:px-4 sm:py-3.5">
            <p className="font-mono text-[0.7rem] font-medium tracking-[0.08em] text-muted">{number}</p>
            <p className="mt-0.5 text-[0.8rem] font-semibold text-ink">{title}</p>
          </div>
        ))}
      </div>
    </form>
  );
}
