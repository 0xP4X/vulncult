import { clsx, type ClassValue } from 'clsx';
import { twMerge } from 'tailwind-merge';
import type { Severity } from './types';

export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs));
}

const posturePenalties: Record<Severity, number> = {
  critical: 25,
  high: 10,
  medium: 4,
  low: 1,
  info: 0,
};

export function postureScore(findings: ReadonlyArray<{ severity: Severity }>) {
  const penalty = findings.reduce((total, finding) => total + posturePenalties[finding.severity], 0);
  return Math.max(0, Math.min(100, Math.round(100 - penalty)));
}

/**
 * Weighted posture score (0–100) using per-finding impact scores when available.
 * Impact is a 0–10 deterministic score combining severity, status and confidence,
 * so a confirmed critical weighs far more than an unverified medium warning.
 */
export function weightedPostureScore(
  findings: ReadonlyArray<{ severity: Severity; impact_score?: number }>,
) {
  if (!findings.some((finding) => typeof finding.impact_score === 'number')) {
    return postureScore(findings);
  }
  // Cap so a long tail of low-impact items cannot zero the score on its own.
  const penalty = findings.reduce((total, finding) => {
    const impact = typeof finding.impact_score === 'number'
      ? finding.impact_score
      : (posturePenalties[finding.severity] ?? 0) / 2.5;
    return total + impact * 3.2;
  }, 0);
  return Math.max(0, Math.min(100, Math.round(100 - penalty)));
}

export function postureLabel(score: number) {
  if (score >= 80) return 'Strong';
  if (score >= 60) return 'Moderate';
  if (score >= 40) return 'Elevated';
  return 'Critical';
}

export function targetHostname(target: string) {
  try {
    return new URL(target).hostname || target;
  } catch {
    return target;
  }
}

export function formatDuration(start: string, end: string) {
  const startTime = new Date(start).getTime();
  const endTime = new Date(end).getTime();
  if (Number.isNaN(startTime) || Number.isNaN(endTime) || endTime < startTime) return null;
  const seconds = Math.max(1, Math.round((endTime - startTime) / 1000));
  if (seconds < 60) return `${seconds}s`;
  const minutes = Math.floor(seconds / 60);
  const remaining = seconds % 60;
  return remaining ? `${minutes}m ${remaining}s` : `${minutes}m`;
}

/** Copy for a CVE that has no CVSS score yet (severity "unknown" or missing). */
export const NOT_SCORED_LABEL = 'Not scored yet';

export function isUnscoredSeverity(severity: string | null | undefined) {
  const value = (severity ?? '').trim().toLowerCase();
  return value === '' || value === 'unknown';
}

export function titleCase(value: string) {
  return value
    .replaceAll('_', ' ')
    .replace(/\b\w/g, (character) => character.toUpperCase());
}

export function formatDate(value: string) {
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;
  return new Intl.DateTimeFormat('en-GB', {
    day: '2-digit',
    month: 'short',
    year: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
    timeZone: 'UTC',
    timeZoneName: 'short',
  }).format(date);
}

export function formatDay(value: string | null) {
  if (!value) return '—';
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;
  return new Intl.DateTimeFormat('en-GB', {
    day: '2-digit',
    month: 'short',
    year: 'numeric',
    timeZone: 'UTC',
  }).format(date);
}

export function formatRelative(value: string) {
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;
  const seconds = Math.round((date.getTime() - Date.now()) / 1000);
  const formatter = new Intl.RelativeTimeFormat('en', { numeric: 'auto' });
  const ranges: Array<[Intl.RelativeTimeFormatUnit, number]> = [
    ['year', 60 * 60 * 24 * 365],
    ['month', 60 * 60 * 24 * 30],
    ['day', 60 * 60 * 24],
    ['hour', 60 * 60],
    ['minute', 60],
  ];
  for (const [unit, secondsInUnit] of ranges) {
    if (Math.abs(seconds) >= secondsInUnit) {
      return formatter.format(Math.round(seconds / secondsInUnit), unit);
    }
  }
  return formatter.format(seconds, 'second');
}

export function downloadJson(value: unknown, filename: string) {
  const blob = new Blob([JSON.stringify(value, null, 2)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = filename;
  anchor.click();
  URL.revokeObjectURL(url);
}

export function getPlanName(account: {
  entitlements: { staff?: boolean; subscriber?: boolean; plan_name?: string };
  subscription?: { plan_name?: string; status?: string } | null;
}): string {
  if (account.entitlements.staff) return 'Staff access';
  const hasBillingPlan = Boolean(
    account.subscription && ['active', 'trialing', 'past_due'].includes(account.subscription.status ?? ''),
  );
  if (hasBillingPlan || account.entitlements.subscriber) {
    return account.entitlements.plan_name || account.subscription?.plan_name || 'Business';
  }
  return 'Free preview';
}

export function hasBillingPlan(account: {
  subscription?: { status?: string } | null;
}): boolean {
  return Boolean(
    account.subscription && ['active', 'trialing', 'past_due'].includes(account.subscription.status ?? ''),
  );
}

/** Server messages arrive in mixed casing and punctuation; show them as sentences. */
export function asSentence(message: string) {
  const text = message.trim();
  if (!text) return text;
  const capped = text[0].toUpperCase() + text.slice(1);
  return /[.!?]$/.test(capped) ? capped : `${capped}.`;
}
