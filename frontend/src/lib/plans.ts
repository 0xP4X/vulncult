import { useQuery } from '@tanstack/react-query';
import { api } from './api';
import type { Plan } from './types';

/**
 * Shown only while /api/plans is unreachable. Keep in step with the plans
 * the backend serves; this is the single copy the homepage and pricing
 * page share.
 */
export const fallbackPlans: Plan[] = [
  {
    slug: 'standard',
    name: 'Free',
    description: 'Check the basics before you commit.',
    price: '$0',
    cadence: 'forever',
    features: [
      '1 limited check every 24 hours',
      'Headers and cookies modules',
      'Preview of 1 finding',
      'No evidence, exports or API access',
    ],
    badge: '',
    cta_label: 'Start a free check',
    checkout_ready: false,
    api_access: false,
    full_report: false,
    featured: false,
  },
  {
    slug: 'business',
    name: 'Business',
    description: 'Full assessments for teams shipping production software.',
    price: 'GH₵29',
    cadence: '/ month',
    features: [
      'Full assessments without daily limits',
      'All 27 modules and assessment profiles',
      'Full findings, evidence and remediation',
      'PDF and JSON report exports',
      '10,000 API requests per month',
      'MCP server for Claude Code',
      'Email support',
    ],
    badge: 'Recommended',
    cta_label: 'Choose Business',
    checkout_ready: true,
    api_access: true,
    full_report: true,
    featured: true,
  },
  {
    slug: 'enterprise',
    name: 'Enterprise',
    description: 'Custom limits, workflows and commercial terms.',
    price: 'Custom',
    cadence: 'annual contract',
    features: [
      'Everything in Business',
      'Custom API limits and target scope',
      'Access review and onboarding',
      'Priority support',
      'Order form and invoicing',
    ],
    badge: '',
    cta_label: 'Talk to sales',
    checkout_ready: false,
    api_access: true,
    full_report: true,
    featured: false,
  },
];

export function planPath(plan: Pick<Plan, 'slug'>) {
  if (plan.slug === 'business') return '/checkout/business';
  if (plan.slug === 'enterprise') return '/contact-sales';
  return '/#scanner';
}

/** Plans from the API with the shared fallback while it is unreachable. */
export function usePlans() {
  const query = useQuery({ queryKey: ['plans'], queryFn: api.plans, staleTime: 5 * 60_000, retry: false });
  const plans = query.data?.plans?.length ? query.data.plans : fallbackPlans;
  return { plans, business: plans.find((plan) => plan.slug === 'business'), query };
}

export function isExclusion(feature: string) {
  return /^no\b/i.test(feature.trim());
}
