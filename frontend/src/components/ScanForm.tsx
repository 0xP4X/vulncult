import { useState, type FormEvent } from 'react';
import {
  WarningCircle,
  ArrowRight,
  CaretDown,
  CircleNotch,
  MagnifyingGlass,
} from '@phosphor-icons/react';
import type { ScanProfile, VerifyPayload } from '../lib/types';
import { cn } from '../lib/utils';
import { Button } from './ui/Button';

const profileLabels: Record<ScanProfile, string> = {
  free: 'Free check (headers + cookies)',
  full: 'Full assessment',
  web: 'Web application',
  infrastructure: 'Infrastructure',
  php: 'PHP runtime',
};

export function ScanForm({
  loading,
  serverError,
  onRun,
  profiles = ['full', 'web', 'infrastructure', 'php'],
  initialTarget = '',
  initialProfile = 'full',
}: {
  loading: boolean;
  serverError?: string | null;
  onRun: (payload: VerifyPayload) => void;
  profiles?: ScanProfile[];
  initialTarget?: string;
  initialProfile?: ScanProfile;
}) {
  const [target, setTarget] = useState(initialTarget);
  const [profile, setProfile] = useState<ScanProfile>(
    profiles.includes(initialProfile) ? initialProfile : profiles[0] ?? 'full',
  );
  const [authorized, setAuthorized] = useState(false);
  const [error, setError] = useState<string | null>(null);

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

  return (
    <form onSubmit={submit} className="mt-8" noValidate>
      <div className="rounded-md border border-line bg-surface p-1.5 shadow-soft transition focus-within:border-brand-300 focus-within:ring-4 focus-within:ring-brand-500/10">
        <div className="flex flex-col sm:flex-row sm:items-center">
          <div className="flex min-w-0 flex-1 items-center gap-3 px-3.5">
            <MagnifyingGlass className="h-5 w-5 shrink-0 text-muted" aria-hidden="true" />
            <input
              id="target"
              name="target"
              type="url"
              value={target}
              onChange={(event) => {
                setTarget(event.target.value);
                if (error) setError(null);
              }}
              placeholder="https://acme.com"
              aria-label="Target URL"
              aria-invalid={Boolean(message)}
              className="h-12 w-full min-w-0 bg-transparent text-[0.95rem] font-medium text-ink outline-none placeholder:text-muted/70"
              autoComplete="url"
              spellCheck={false}
            />
          </div>

          <div className="relative border-t border-line px-1 sm:border-l sm:border-t-0">
            <select
              id="profile"
              name="profile"
              value={profile}
              onChange={(event) => setProfile(event.target.value as ScanProfile)}
              aria-label="Scan profile"
              className="h-12 w-full cursor-pointer appearance-none rounded bg-transparent py-0 pl-3.5 pr-9 text-[0.82rem] font-semibold text-ink outline-none sm:w-[154px]"
            >
              {profiles.map((value) => (
                <option key={value} value={value}>{profileLabels[value]}</option>
              ))}
            </select>
            <CaretDown className="pointer-events-none absolute right-4 top-1/2 h-4 w-4 -translate-y-1/2 text-muted" />
          </div>

          <Button
            type="submit"
            size="lg"
            className="mt-1.5 w-full shrink-0 rounded-md px-4 sm:mt-0 sm:w-auto sm:rounded-l-none sm:rounded-r-md xl:px-6"
            disabled={loading}
          >
            {loading ? (
              <>
                <CircleNotch className="h-4 w-4 animate-spin" />
                Assessing…
              </>
            ) : (
              <>
                <span className="lg:hidden xl:inline">Start scan</span>
                <span className="hidden lg:inline xl:hidden">Scan</span>
                <ArrowRight className="h-4 w-4" />
              </>
            )}
          </Button>
        </div>
      </div>

      <div className="mt-4">
        <label className="flex cursor-pointer items-start gap-2.5 text-[0.8rem] leading-5 text-muted">
          <input
            type="checkbox"
            checked={authorized}
            onChange={(event) => {
              setAuthorized(event.target.checked);
              if (error) setError(null);
            }}
            className="mt-0.5 h-4 w-4 shrink-0 cursor-pointer rounded border-line accent-brand-500"
          />
          <span>I confirm I am authorized to assess this target.</span>
        </label>
      </div>

      <p className="mt-2 pl-[1.65rem] text-[0.7rem] leading-5 text-muted">
        A timestamped attestation is recorded with your account for each assessment.
      </p>

      {message ? (
        <div
          role="alert"
          className={cn(
            'mt-4 flex items-start gap-2.5 rounded-md border border-red-200 bg-red-50 px-3.5 py-3 text-[0.82rem] font-medium text-red-700 dark:border-red-500/25 dark:bg-red-500/10 dark:text-red-300',
            'dark:border-red-500/25 dark:bg-red-500/10 dark:text-red-300',
          )}
        >
          <WarningCircle className="mt-0.5 h-4 w-4 shrink-0" />
          <span>{message}</span>
        </div>
      ) : null}
    </form>
  );
}
