import { useState, type FormEvent } from 'react';
import {
  WarningCircle,
  ArrowRight,
  MagnifyingGlass,
  ShieldCheck,
} from '@phosphor-icons/react';
import type { ScanProfile, VerifyPayload } from '../lib/types';
import { Button } from './ui/Button';
import { Spinner } from './ui/Spinner';

const profileLabels: Record<ScanProfile, string> = {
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
      <div className="rounded-lg border border-line bg-surface shadow-soft transition duration-200 focus-within:border-brand-300 focus-within:ring-2 focus-within:ring-brand-500/15">
        <div className="p-4 sm:p-5">
          {/* Target URL Input - Full Width */}
          <div className="mb-4">
            <label htmlFor="target" className="mb-2 block text-[0.8125rem] font-medium text-ink">
              Target URL
            </label>
            <div className="relative">
              <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" className="absolute left-3.5 top-1/2 h-5 w-5 -translate-y-1/2 text-muted" aria-hidden="true">
                <circle cx="11" cy="11" r="8" />
                <line x1="21" y1="21" x2="16.65" y2="16.65" />
              </svg>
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
                className="h-12 w-full pl-12 pr-4 text-[0.9375rem] font-medium text-ink bg-transparent outline-none placeholder:text-muted/60 transition-colors border border-line bg-surface rounded-lg focus:border-brand-400 focus:ring-2 focus:ring-brand-500/10 focus:outline-none"
              />
              {message && (
                <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" className="absolute right-3.5 top-1/2 h-5 w-5 -translate-y-1/2 text-red-500" aria-hidden="true">
                  <circle cx="12" cy="12" r="10" />
                  <line x1="12" y1="8" x2="12" y2="12" />
                  <line x1="12" y1="16" x2="12.01" y2="16" />
                </svg>
              )}
            </div>
            {message && (
              <p className="mt-2 flex items-start gap-2 rounded-lg border border-red-200 bg-red-50 px-3 py-2.5 text-[0.8125rem] font-medium text-red-700 dark:border-red-500/30 dark:bg-red-500/10 dark:text-red-300" role="alert">
                <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" className="mt-0.5 h-4 w-4 shrink-0">
                  <circle cx="12" cy="12" r="10" />
                  <line x1="12" y1="8" x2="12" y2="12" />
                  <line x1="12" y1="16" x2="12.01" y2="16" />
                </svg>
                <span>{message}</span>
              </p>
            )}
          </div>

          {/* Profile Selector - Full Width on Mobile, Side by Side on Desktop */}
          <div className="mb-4 sm:grid sm:grid-cols-[1fr_200px] sm:gap-3 sm:items-end">
            <div>
              <label htmlFor="profile" className="mb-2 block text-[0.8125rem] font-medium text-ink">
                Scan profile
              </label>
              <div className="relative">
                <select
                  id="profile"
                  name="profile"
                  value={profile}
                  onChange={(event) => setProfile(event.target.value as ScanProfile)}
                  aria-label="Scan profile"
                  className="h-12 w-full cursor-pointer appearance-none rounded-lg bg-surface border border-line px-4 pr-10 py-0 text-[0.875rem] font-medium text-ink outline-none transition-colors focus:border-brand-400 focus:ring-2 focus:ring-brand-500/10 focus:outline-none"
                >
                  {profiles.map((value) => (
                    <option key={value} value={value}>{profileLabels[value]}</option>
                  ))}
                </select>
                <div className="pointer-events-none absolute right-3.5 top-1/2 h-5 w-5 -translate-y-1/2 text-muted">
                  <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                    <polyline points="6 9 12 15 18 9" />
                  </svg>
                </div>
              </div>
            </div>

            <div className="mt-3 sm:mt-0">
              <button
                type="button"
                onClick={() => setShowProfileDetails(!showProfileDetails)}
                className="h-12 w-full sm:w-auto rounded-lg border border-line bg-surface px-4 py-0 text-[0.8125rem] font-medium text-muted hover:bg-surface-soft hover:text-ink transition-colors flex items-center gap-2"
              >
                {showProfileDetails ? 'Hide details' : 'Show profile details'}
                <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" className={showProfileDetails ? 'rotate-180' : ''}>
                  <polyline points="6 9 12 15 18 9" />
                </svg>
              </button>
            </div>
          </div>

          {/* Profile Details Tooltip/Expansion */}
          {showProfileDetails && (
            <div className="mt-3 rounded-lg border border-line bg-surface-soft p-4 animate-slide-down">
              <p className="text-[0.8125rem] font-medium text-ink mb-3">What this profile includes:</p>
              <ul className="space-y-2 text-[0.8125rem] text-muted">
                {profile === 'free' && [
                  'Security headers analysis (CSP, HSTS, X-Frame-Options)',
                  'Cookie security flags (Secure, HttpOnly, SameSite)',
                ].map((item, i) => (
                  <li key={i} className="flex items-center gap-2">
                    <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="#10B981" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" className="shrink-0">
                      <polyline points="20 6 9 17 4 12" />
                    </svg>
                    <span>{item}</span>
                  </li>
                ))}
                {profile === 'full' && [
                  'All 27 security modules',
                  'Headers, cookies, CORS, CSP deep analysis',
                  'TLS certificates, HSTS, redirects',
                  'Exposed files, robots.txt, sitemap',
                  'Tech fingerprinting, API discovery',
                  'Information leakage, mixed content',
                  'Clickjacking, subresource integrity',
                  'JS dependencies, cache headers',
                  'CDN/WAF detection, email auth',
                  'PHP runtime CVEs, port scanning',
                  'Service detection, OS fingerprinting',
                  'DNS enumeration, active exploits',
                  'Web vulns (SQLi, XSS, path traversal, SSRF, RCE)',
                  'Secrets exposure, auth patterns',
                  'Prototype pollution, DOM clobbering',
                  'JWT weaknesses, AI feature risks',
                  'Supply chain, client validation',
                  'Crypto weaknesses',
                ].map((item, i) => (
                  <li key={i} className="flex items-center gap-2">
                    <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="#10B981" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" className="shrink-0">
                      <polyline points="20 6 9 17 4 12" />
                    </svg>
                    <span>{item}</span>
                  </li>
                ))}
                {profile === 'web' && [
                  'Security headers (CSP, HSTS, X-Frame-Options)',
                  'Cookie security (Secure, HttpOnly, SameSite)',
                  'CORS policies (reflected origins, wildcards)',
                  'CSP deep analysis (bypasses, unsafe sources)',
                  'HTTP methods (TRACE, risky methods)',
                  'Server disclosure (version headers)',
                  'Tech fingerprinting (CMS, frameworks)',
                  'Directory listing exposure',
                  'API discovery (OpenAPI, GraphQL)',
                  'Information leakage (source maps, debug)',
                  'Mixed content detection',
                  'Clickjacking protection',
                  'Subresource integrity',
                  'JS dependency inventory',
                  'Cache control headers',
                ].map((item, i) => (
                  <li key={i} className="flex items-center gap-2">
                    <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="#10B981" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" className="shrink-0">
                      <polyline points="20 6 9 17 4 12" />
                    </svg>
                    <span>{item}</span>
                  </li>
                ))}
                {profile === 'transport' && [
                  'TLS configuration & certificate validation',
                  'HSTS policy & preload eligibility',
                  'Redirect chain analysis (open redirects, downgrades)',
                  'TLS protocol versions (1.0/1.1/1.2/1.3)',
                  'Cipher suite analysis',
                ].map((item, i) => (
                  <li key={i} className="flex items-center gap-2">
                    <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="#10B981" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" className="shrink-0">
                      <polyline points="20 6 9 17 4 12" />
                    </svg>
                    <span>{item}</span>
                  </li>
                ))}
                {profile === 'exposure' && [
                  'Sensitive files (.git, .env, config)',
                  'Security.txt (RFC 9116)',
                  'Robots.txt & sitemap parsing',
                  'API discovery (OpenAPI, GraphQL)',
                  'Information leakage (source maps, debug)',
                  'Mixed content detection',
                ].map((item, i) => (
                  <li key={i} className="flex items-center gap-2">
                    <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="#10B981" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" className="shrink-0">
                      <polyline points="20 6 9 17 4 12" />
                    </svg>
                    <span>{item}</span>
                  </li>
                ))}
                {profile === 'email' && [
                  'SPF record validation',
                  'DKIM signature verification',
                  'DMARC policy analysis',
                ].map((item, i) => (
                  <li key={i} className="flex items-center gap-2">
                    <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="#10B981" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" className="shrink-0">
                      <polyline points="20 6 9 17 4 12" />
                    </svg>
                    <span>{item}</span>
                  </li>
                ))}
                {profile === 'edge' && [
                  'CDN detection (Cloudflare, Akamai, Fastly)',
                  'WAF fingerprinting (ModSecurity, Cloudflare WAF)',
                  'Reverse proxy detection',
                ].map((item, i) => (
                  <li key={i} className="flex items-center gap-2">
                    <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="#10B981" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" className="shrink-0">
                      <polyline points="20 6 9 17 4 12" />
                    </svg>
                    <span>{item}</span>
                  </li>
                ))}
                {profile === 'infrastructure' && [
                  'HTTP methods (risky methods like TRACE)',
                  'Server disclosure (version banners)',
                  'Tech fingerprinting (CMS, frameworks)',
                  'Exposed files & directory listing',
                  'CDN & WAF hints',
                ].map((item, i) => (
                  <li key={i} className="flex items-center gap-2">
                    <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="#10B981" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" className="shrink-0">
                      <polyline points="20 6 9 17 4 12" />
                    </svg>
                    <span>{item}</span>
                  </li>
                ))}
                {profile === 'php' && [
                  'PHP version detection & CVE matching',
                  'PHP2Shell vulnerability assessment',
                  'Deployment SAPI detection (FPM, mod_php, CGI)',
                  'Session upload_progress exposure',
                  'Session ID injection',
                  'Session exposure analysis',
                ].map((item, i) => (
                  <li key={i} className="flex items-center gap-2">
                    <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="#10B981" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" className="shrink-0">
                      <polyline points="20 6 9 17 4 12" />
                    </svg>
                    <span>{item}</span>
                  </li>
                ))}
              </ul>
            </div>
          )}

          {/* Authorization Checkbox */}
          <div className="mt-4">
            <label className="flex cursor-pointer items-start gap-3 text-[0.8125rem] leading-6 text-muted">
              <input
                type="checkbox"
                checked={authorized}
                onChange={(event) => {
                  setAuthorized(event.target.checked);
                  if (error) setError(null);
                }}
                className="mt-0.5 h-4.5 w-4.5 shrink-0 cursor-pointer rounded border-line accent-brand-500 focus:ring-2 focus:ring-brand-500/20"
              />
              <span className="leading-6">I confirm I am authorized to assess this target. A timestamped attestation is recorded with your account.</span>
            </label>
          </div>
        </div>

        {/* Submit Button */}
        <Button
          type="submit"
          size="lg"
          className="w-full sm:w-auto mt-4 sm:mt-0"
          disabled={loading}
        >
          {loading ? (
            <>
              <svg className="animate-spin h-5 w-5" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                <circle cx="12" cy="12" r="10" strokeOpacity="0.25" />
                <path d="M12 2a10 10 0 0 1 10 10" strokeLinecap="round" />
              </svg>
              <span>Running assessment…</span>
            </>
          ) : (
            <>
              <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" className="h-5 w-5">
                <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
              </svg>
              <span>Start assessment</span>
              <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" className="ml-2">
                <line x1="5" y1="12" x2="19" y2="12" />
                <polyline points="12 5 19 12 12 19" />
              </svg>
            </>
          )}
        </Button>
      </div>

      {/* Attestation Note */}
      <p className="mt-4 text-center text-[0.75rem] leading-5 text-muted">
        A timestamped attestation is recorded with your account for each assessment.
      </p>
    </form>
  );
}