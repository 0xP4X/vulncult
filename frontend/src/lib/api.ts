import type {
  ComplianceAsset,
  ComplianceFramework,
  ComplianceMatrix,
  ComplianceProgramme,
  LedgerInfo,
  LedgerReceipt,
  LedgerVerification,
  AccountAnalytics,
  AccountResponse,
  AdvisoryDetail,
  ExposureAlert,
  AssessmentBrief,
  AdvisoryList,
  AdvisoryQuery,
  AssessmentJob,
  AuthSession,
  CreateApiKeyResponse,
  DocDetail,
  DocsResponse,

  Health,
  LeadPayload,
  LeadResponse,
  LegalDetail,
  LegalSummary,
  ModulesResponse,
  Plan,
  Run,
  SearchResponse,
  VerifyPayload,
  AssetRecord,
  AuditPageResponse,
  ComplianceReport,
  ExceptionKind,
  FindingException,
  ScheduleFrequency,
  ScheduleStatus,
  ScanSchedule,
  ConsentResponse,
  CheckoutResponse,
} from './types';
import { analyticsAllowed } from './consent';

const API_BASE = import.meta.env.VITE_API_BASE ?? '';

export class ApiError extends Error {
  status: number;
  code: string;

  constructor(message: string, status: number, code = '') {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.code = code;
  }
}

function csrfToken(): string {
  const match = document.cookie.match(/(?:^|; )csrftoken=([^;]+)/);
  return match ? decodeURIComponent(match[1]) : '';
}

let complianceOrg: number | null = null;

function orgHeaders(): Record<string, string> {
  return complianceOrg === null ? {} : { 'X-VulnCult-Org': String(complianceOrg) };
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const method = (init?.method ?? 'GET').toUpperCase();
  const headers = new Headers(init?.headers);
  headers.set('Accept', 'application/json');
  if (init?.body && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json');
  }
  if (!['GET', 'HEAD', 'OPTIONS'].includes(method)) {
    const token = csrfToken();
    if (token) headers.set('X-CSRFToken', token);
  }
  const response = await fetch(`${API_BASE}${path}`, {
    ...init,
    method,
    headers,
    credentials: 'same-origin',
  });

  let payload: unknown = null;
  try {
    payload = await response.json();
  } catch {
    payload = null;
  }

  if (!response.ok) {
    const object = payload && typeof payload === 'object' ? (payload as Record<string, unknown>) : null;
    const message = object && 'error' in object
      ? String(object.error)
      : `Request failed with HTTP ${response.status}`;
    const code = object && 'code' in object ? String(object.code) : '';
    throw new ApiError(message, response.status, code);
  }

  return payload as T;
}

export const api = {
  // Generic HTTP methods
  get: <T>(path: string) => request<T>(path),
  post: <T>(path: string, body: unknown) => request<T>(path, { method: 'POST', body: JSON.stringify(body) }),
  patch: <T>(path: string, body: unknown) => request<T>(path, { method: 'PATCH', body: JSON.stringify(body) }),
  delete: <T>(path: string) => request<T>(path, { method: 'DELETE' }),

  authSession: () => request<AuthSession>('/api/auth/session'),
  register: (payload: {
    name: string;
    email: string;
    company?: string;
    password: string;
    consent: boolean;
    marketing_opt_in?: boolean;
  }) =>
    request<AuthSession>('/api/auth/register', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  login: (email: string, password: string) =>
    request<AuthSession>('/api/auth/login', {
      method: 'POST',
      body: JSON.stringify({ email, password }),
    }),
  logout: () =>
    request<{ ok: boolean }>('/api/auth/logout', {
      method: 'POST',
      body: '{}',
    }),
  requestPasswordReset: (email: string) =>
    request<{ ok: boolean }>('/api/auth/password-reset', {
      method: 'POST',
      body: JSON.stringify({ email }),
    }),
  confirmPasswordReset: (uid: string, token: string, password: string) =>
    request<{ ok: boolean }>('/api/auth/password-reset/confirm', {
      method: 'POST',
      body: JSON.stringify({ uid, token, password }),
    }),
  resendEmailVerification: () =>
    request<{ ok: boolean; email_verified: boolean }>('/api/auth/email-verification', {
      method: 'POST',
      body: '{}',
    }),
  verifyEmail: (token: string) =>
    request<{ ok: boolean; email_verified: boolean }>('/api/auth/email-verification/confirm', {
      method: 'POST',
      body: JSON.stringify({ token }),
    }),
  account: () => request<AccountResponse>('/api/account'),
  accountAnalytics: (days = 30) =>
    request<AccountAnalytics>(`/api/account/analytics?days=${encodeURIComponent(String(days))}`),
  createAssessment: (payload: VerifyPayload) =>
    request<AssessmentJob>('/api/account/assessments', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  cancelAssessment: (id: string) =>
    request<AssessmentJob>(`/api/account/assessments/${encodeURIComponent(id)}/cancel`, {
      method: 'POST',
      body: '{}',
    }),
  assessmentJob: (id: string) =>
    request<AssessmentJob>(`/api/account/assessments/${encodeURIComponent(id)}`),
  updateProfile: (payload: { name: string; company: string; marketing_opt_in?: boolean }) =>
    request<AccountResponse>('/api/account/profile', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  changePassword: (currentPassword: string, newPassword: string) =>
    request<{ ok: boolean }>('/api/account/password', {
      method: 'POST',
      body: JSON.stringify({
        current_password: currentPassword,
        new_password: newPassword,
      }),
    }),
  deleteAccount: (password: string, confirm: string) =>
    request<{ ok: boolean }>('/api/account/delete', {
      method: 'POST',
      body: JSON.stringify({ password, confirm }),
    }),
  cancelSubscription: (reason = '') =>
    request<{ ok: boolean }>('/api/account/subscription/cancel', {
      method: 'POST',
      body: JSON.stringify({ reason }),
    }),
  resumeSubscription: () =>
    request<{ ok: boolean }>('/api/account/subscription/resume', {
      method: 'POST',
      body: '{}',
    }),
  managePayment: () =>
    request<{ url: string }>('/api/account/subscription/manage', {
      method: 'POST',
      body: '{}',
    }),
  createApiKey: (name: string, expiresInDays?: number) =>
    request<CreateApiKeyResponse>('/api/account/keys', {
      method: 'POST',
      body: JSON.stringify({ name, expires_in_days: expiresInDays }),
    }),
  revokeApiKey: (id: string) =>
    request<{ key: AccountResponse['keys'][number] }>(
      `/api/account/keys/${encodeURIComponent(id)}/revoke`,
      { method: 'POST', body: '{}' },
    ),
  health: () => request<Health>('/api/health'),
  modules: () => request<ModulesResponse>('/api/modules'),
  plans: () => request<{ plans: Plan[] }>('/api/plans'),
  legal: () => request<{ version: string; documents: LegalSummary[] }>('/api/legal'),
  legalDoc: (slug: string) =>
    request<LegalDetail>(`/api/legal/${encodeURIComponent(slug)}`),
  consent: (analytics: boolean) =>
    request<ConsentResponse>('/api/consent', {
      method: 'POST',
      body: JSON.stringify({ analytics }),
    }),
  checkout: (plan: string, returnTo = '/account/billing') =>
    request<CheckoutResponse>('/api/checkout', {
      method: 'POST',
      body: JSON.stringify({ plan, return_to: returnTo }),
    }),
  lead: (payload: LeadPayload) =>
    request<LeadResponse>('/api/leads', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  verify: (payload: VerifyPayload) =>
    request<Run>('/api/verify', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  /** The organization the compliance page was loaded for; mutations carry it so a stale tab can't write elsewhere. */
  setComplianceOrg: (id: number | null) => {
    complianceOrg = id;
  },
  complianceFrameworks: () => request<{ frameworks: ComplianceFramework[] }>('/api/compliance/frameworks'),
  complianceProgramme: () =>
    request<{ programme: ComplianceProgramme | null; role: string; organization_id: number; organization_name: string }>(
      '/api/compliance/programme',
    ),
  createComplianceProgramme: (body: { framework: string; tier: number; institution_type: string }) =>
    request<{ programme: ComplianceProgramme }>('/api/compliance/programme', { method: 'POST', body: JSON.stringify(body), headers: orgHeaders() }),
  updateComplianceProgramme: (body: Partial<ComplianceProgramme>) =>
    request<{ programme: ComplianceProgramme }>('/api/compliance/programme', { method: 'PATCH', body: JSON.stringify(body), headers: orgHeaders() }),
  complianceMatrix: () => request<ComplianceMatrix>('/api/compliance/matrix'),
  complianceAssets: () => request<{ assets: ComplianceAsset[] }>('/api/compliance/assets'),
  addComplianceAsset: (target: string) =>
    request<{ asset: ComplianceAsset }>('/api/compliance/assets', { method: 'POST', body: JSON.stringify({ target }), headers: orgHeaders() }),
  verifyComplianceAsset: (id: number) =>
    request<{ result: { ok: boolean; method: string; detail: string }; asset: ComplianceAsset }>(
      `/api/compliance/assets/${id}/verify`,
      { method: 'POST', body: '{}', headers: orgHeaders() },
    ),
  removeComplianceAsset: (id: number) =>
    request<{ ok: boolean }>(`/api/compliance/assets/${id}`, { method: 'DELETE', headers: orgHeaders() }),
  updateRegisterEntry: (ref: string, body: Record<string, unknown>) =>
    request<{ entry: { ref: string; status: string } }>(`/api/compliance/register/${encodeURIComponent(ref)}`, {
      method: 'PATCH',
      body: JSON.stringify(body),
      headers: orgHeaders(),
    }),
  run: (id: string) => request<Run>(`/api/runs/${encodeURIComponent(id)}`),
  runLedger: (id: string) =>
    request<{ entry: LedgerInfo | null; receipt?: LedgerReceipt }>(`/api/runs/${encodeURIComponent(id)}/ledger`),
  shareRunProof: (id: string) =>
    request<{ entry: LedgerInfo }>(`/api/runs/${encodeURIComponent(id)}/ledger`, { method: 'POST', body: '{}' }),
  withdrawRunProof: (id: string) =>
    request<{ entry: LedgerInfo }>(`/api/runs/${encodeURIComponent(id)}/ledger`, { method: 'DELETE' }),
  ledgerReceipt: (token: string) =>
    request<{ receipt: LedgerReceipt; verification: LedgerVerification; shared_at: string | null; verify_url: string }>(
      `/api/ledger/receipts/${encodeURIComponent(token)}`,
    ),
  search: (query: string, limit = 20, offset = 0) => {
    const params = new URLSearchParams({
      q: query,
      limit: String(limit),
      offset: String(offset),
    });
    return request<SearchResponse>(`/api/search?${params.toString()}`);
  },
  assessmentBrief: (id: string) =>
    request<AssessmentBrief>(`/api/runs/${encodeURIComponent(id)}/brief`),
  runPdfUrl: (id: string) => `${API_BASE}/api/runs/${encodeURIComponent(id)}/pdf`,
  docs: () => request<DocsResponse>('/api/docs'),
  doc: (slug: string) => request<DocDetail>(`/api/docs/${encodeURIComponent(slug)}`),
  advisories: (query: AdvisoryQuery = {}) => {
    const params = new URLSearchParams();
    if (query.q) params.set('q', query.q);
    if (query.sort) params.set('sort', query.sort);
    if (query.severity) params.set('severity', query.severity);
    if (query.status) params.set('status', query.status);
    if (query.known_exploited !== undefined) {
      params.set('known_exploited', String(query.known_exploited));
    }
    if (query.has_check !== undefined) params.set('has_check', String(query.has_check));
    if (query.limit !== undefined) params.set('limit', String(query.limit));
    if (query.offset !== undefined) params.set('offset', String(query.offset));
    const suffix = params.toString();
    return request<AdvisoryList>(`/api/advisories${suffix ? `?${suffix}` : ''}`);
  },
  alerts: () => request<{ alerts: ExposureAlert[]; unread: number }>('/api/alerts'),
  markAlertRead: (id: number) => request<{ ok?: boolean }>(`/api/alerts/${id}/read`, { method: 'POST' }),
  advisory: (cveId: string) =>
    request<AdvisoryDetail>(`/api/advisories/${encodeURIComponent(cveId)}`),
  track: (name: string, label = '', path = window.location.pathname) => {
    if (!analyticsAllowed()) return;
    const body = JSON.stringify({ name, label, path });
    void fetch(`${API_BASE}/api/events`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
      body,
      keepalive: true,
    }).catch(() => {
      /* Analytics must never block the user journey. */
    });
  },
  // Enterprise features
  accountExceptions: () =>
    request<{ exceptions: FindingException[] }>('/api/account/exceptions'),
  accountExceptionCreate: (payload: {
    check_id: string;
    target_pattern?: string;
    scope?: 'finding' | 'check';
    kind: ExceptionKind;
    reason: string;
    approved_by?: string;
    expires_in_days?: number;
  }) =>
    request<{ ok: boolean; exception: FindingException }>('/api/account/exceptions/create', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  accountExceptionRevoke: (id: number) =>
    request<{ ok: boolean; exception: FindingException }>(
      `/api/account/exceptions/${id}/revoke`,
      { method: 'POST', body: '{}' },
    ),
  accountSchedules: () =>
    request<{ schedules: ScanSchedule[] }>('/api/account/schedules'),
  accountScheduleCreate: (payload: {
    target: string;
    frequency: ScheduleFrequency;
    modules?: string[];
    path?: string;
    profile?: string;
  }) =>
    request<{ ok: boolean; schedule: ScanSchedule }>('/api/account/schedules/create', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  accountScheduleUpdate: (id: number, payload: { status?: ScheduleStatus; frequency?: ScheduleFrequency; target?: string }) =>
    request<{ ok: boolean; schedule: ScanSchedule }>(`/api/account/schedules/${id}`, {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  accountScheduleDelete: (id: number) =>
    request<{ ok: boolean }>(`/api/account/schedules/${id}/delete`, {
      method: 'POST',
      body: '{}',
    }),
  accountAssets: () => request<{ assets: AssetRecord[] }>('/api/account/assets'),
  accountAssetCreate: (payload: {
    target: string;
    authorized?: boolean;
    authorization_reference?: string;
    label?: string;
    tags?: string[];
  }) =>
    request<{ ok: boolean; asset: AssetRecord }>('/api/account/assets/create', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  accountAssetUpdate: (id: number, payload: Partial<Pick<AssetRecord, 'target' | 'label' | 'tags' | 'authorized' | 'authorization_reference'>>) =>
    request<{ ok: boolean; asset: AssetRecord }>(`/api/account/assets/${id}`, {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  accountAssetDelete: (id: number) =>
    request<{ ok: boolean }>(`/api/account/assets/${id}/delete`, {
      method: 'POST',
      body: '{}',
    }),
  accountAudit: (limit = 50, offset = 0) =>
    request<AuditPageResponse>(`/api/account/audit?limit=${limit}&offset=${offset}`),
  runExportUrl: (runId: string, fmt: 'sarif' | 'csv' | 'json') =>
    `${API_BASE}/api/runs/${encodeURIComponent(runId)}/export/${fmt}`,
  accountCompliance: (runId: string) =>
    request<ComplianceReport>(`/api/runs/${encodeURIComponent(runId)}/compliance`),
};
