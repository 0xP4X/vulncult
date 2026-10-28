import { useRef, useState, type FormEvent } from 'react';
import { useMutation } from '@tanstack/react-query';
import { WarningCircle, CheckCircle } from '@phosphor-icons/react';
import { api } from '../lib/api';
import type { Plan } from '../lib/types';
import { Button } from './ui/Button';
import { Spinner } from './ui/Spinner';

export function LeadCaptureForm({
  plans,
  selectedPlan,
  onPlanChange,
  source = 'pricing',
  trackPath = '/pricing',
}: {
  plans: Plan[];
  selectedPlan: string;
  onPlanChange: (slug: string) => void;
  source?: string;
  trackPath?: string;
}) {
  const [name, setName] = useState('');
  const [email, setEmail] = useState('');
  const [company, setCompany] = useState('');
  const [role, setRole] = useState('');
  const [message, setMessage] = useState('');
  const [consent, setConsent] = useState(false);
  const [website, setWebsite] = useState('');
  const opened = useRef(false);

  const mutation = useMutation({
    mutationFn: api.lead,
    onSuccess: () => {
      setName('');
      setEmail('');
      setCompany('');
      setRole('');
      setMessage('');
      setConsent(false);
    },
  });

  function markOpened() {
    if (opened.current) return;
    opened.current = true;
    api.track('lead_form_open', selectedPlan, trackPath);
  }

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    mutation.mutate({
      name: name.trim(),
      email: email.trim(),
      company: company.trim(),
      role: role.trim(),
      plan: selectedPlan,
      source,
      message: message.trim(),
      consent,
      website,
    });
  }

  if (mutation.isSuccess) {
    return (
      <div className="flex flex-col items-start rounded-md border border-emerald-200 bg-emerald-50 p-6 dark:border-emerald-500/25 dark:bg-emerald-500/10">
        <span className="flex h-11 w-11 items-center justify-center rounded bg-emerald-600 text-white">
          <CheckCircle className="h-5 w-5" />
        </span>
        <h3 className="mt-4 font-display text-xl font-bold tracking-tight text-ink">
          Request received.
        </h3>
        <p className="mt-2 max-w-lg text-[0.88rem] leading-6 text-muted-strong">
          {mutation.data?.message ?? 'We will follow up by email.'} We have your request and
          the selected plan.
        </p>
        <button
          type="button"
          className="mt-5 text-[0.8rem] font-semibold text-brand-600 hover:text-brand-700 dark:text-brand-400"
          onClick={() => mutation.reset()}
        >
          Send another request
        </button>
      </div>
    );
  }

  return (
    <form onSubmit={submit} onFocusCapture={markOpened} className="grid gap-4" noValidate>
      <div className="grid gap-4 sm:grid-cols-2">
        <label className="block">
          <span className="text-[0.72rem] font-bold tracking-[0.04em] text-muted">
            Name
          </span>
          <input
            required
            value={name}
            onChange={(event) => setName(event.target.value)}
            autoComplete="name"
            className="mt-1.5 h-11 w-full rounded border border-line bg-surface px-3.5 text-[0.9rem] font-medium text-ink outline-none transition focus:border-brand-300 focus:ring-4 focus:ring-brand-500/10"
            placeholder="Your name"
          />
        </label>
        <label className="block">
          <span className="text-[0.72rem] font-bold tracking-[0.04em] text-muted">
            Work email
          </span>
          <input
            required
            type="email"
            value={email}
            onChange={(event) => setEmail(event.target.value)}
            autoComplete="email"
            className="mt-1.5 h-11 w-full rounded border border-line bg-surface px-3.5 text-[0.9rem] font-medium text-ink outline-none transition focus:border-brand-300 focus:ring-4 focus:ring-brand-500/10"
            placeholder="you@company.com"
          />
        </label>
        <label className="block">
          <span className="text-[0.72rem] font-bold tracking-[0.04em] text-muted">
            Company
          </span>
          <input
            value={company}
            onChange={(event) => setCompany(event.target.value)}
            autoComplete="organization"
            className="mt-1.5 h-11 w-full rounded border border-line bg-surface px-3.5 text-[0.9rem] font-medium text-ink outline-none transition focus:border-brand-300 focus:ring-4 focus:ring-brand-500/10"
            placeholder="Organization"
          />
        </label>
        <label className="block">
          <span className="text-[0.72rem] font-bold tracking-[0.04em] text-muted">
            Role
          </span>
          <input
            value={role}
            onChange={(event) => setRole(event.target.value)}
            autoComplete="organization-title"
            className="mt-1.5 h-11 w-full rounded border border-line bg-surface px-3.5 text-[0.9rem] font-medium text-ink outline-none transition focus:border-brand-300 focus:ring-4 focus:ring-brand-500/10"
            placeholder="Security, platform, engineering"
          />
        </label>
      </div>

      <label className="block">
        <span className="text-[0.72rem] font-bold tracking-[0.04em] text-muted">
          Plan
        </span>
        <select
          value={selectedPlan}
          onChange={(event) => onPlanChange(event.target.value)}
          className="mt-1.5 h-11 w-full cursor-pointer rounded border border-line bg-surface px-3 text-[0.9rem] font-semibold text-ink outline-none transition focus:border-brand-300 focus:ring-4 focus:ring-brand-500/10"
        >
          {plans.map((plan) => (
            <option key={plan.slug} value={plan.slug}>
              {plan.name} · {plan.price} {plan.cadence}
            </option>
          ))}
        </select>
      </label>

      <label className="block">
        <span className="text-[0.72rem] font-bold tracking-[0.04em] text-muted">
          What do you need to assess?
        </span>
        <textarea
          value={message}
          onChange={(event) => setMessage(event.target.value)}
          rows={4}
          maxLength={2000}
          className="mt-1.5 w-full resize-y rounded border border-line bg-surface px-3.5 py-3 text-[0.9rem] leading-6 font-medium text-ink outline-none transition focus:border-brand-300 focus:ring-4 focus:ring-brand-500/10"
          placeholder="Targets, hosting model, timeline or audit requirement."
        />
      </label>

      <div className="absolute -left-[9999px] top-auto h-px w-px overflow-hidden" aria-hidden="true">
        <label>
          Website
          <input
            tabIndex={-1}
            autoComplete="off"
            value={website}
            onChange={(event) => setWebsite(event.target.value)}
          />
        </label>
      </div>

      <label className="flex cursor-pointer items-start gap-2.5 text-[0.8rem] leading-5 text-muted">
        <input
          type="checkbox"
          required
          checked={consent}
          onChange={(event) => setConsent(event.target.checked)}
          className="mt-0.5 h-4 w-4 shrink-0 cursor-pointer rounded border-line accent-brand-500"
        />
        <span>I agree to be contacted about this request.</span>
      </label>

      {mutation.isError ? (
        <div
          role="alert"
          className="flex items-start gap-2.5 rounded-md border border-red-200 bg-red-50 px-3.5 py-3 text-[0.82rem] font-medium text-red-700 dark:border-red-500/25 dark:bg-red-500/10 dark:text-red-300"
        >
          <WarningCircle className="mt-0.5 h-4 w-4 shrink-0" />
          <span>{mutation.error.message}</span>
        </div>
      ) : null}

      <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <p className="max-w-md text-[0.72rem] leading-5 text-muted">
          We use these details only to respond to your request.
        </p>
        <Button type="submit" size="md" disabled={mutation.isPending} className="shrink-0">
          {mutation.isPending ? (
            <>
              <Spinner className="h-4 w-4" />
              Sending…
            </>
          ) : (
            'Request access'
          )}
        </Button>
      </div>
    </form>
  );
}
