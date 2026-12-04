export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';
export type CheckStatus = 'pass' | 'warn' | 'fail' | 'confirmed' | 'unknown' | 'info';
export type ScanProfile =
  | 'free'
  | 'full'
  | 'web'
  | 'transport'
  | 'exposure'
  | 'email'
  | 'edge'
  | 'infrastructure'
  | 'php';

export interface Check {
  id: string;
  title: string;
  status: CheckStatus;
  severity: Severity;
  summary: string;
  evidence?: Record<string, unknown>;
  recommendation?: string;
  duration_ms: number;
  module: string;
  module_name: string;
  locked?: boolean;
  confidence?: 'high' | 'medium' | 'low';
  impact_score?: number;
}

export interface ReportAccess {
  full_report: boolean;
  subscriber: boolean;
  plan: string;
  plan_name: string;
  upgrade_url: string;
  preview: boolean;
  locked_findings: number;
  locked_checks: number;
  locked_evidence: boolean;
  locked_exports: boolean;
  report_export?: boolean;
  free_scan: {
    daily_scan_limit: number;
    preview_findings: number;
    preview_checks: number;
    modules: string[];
  } | null;
}

export interface ScanTarget {
  url: string;
  resolved_ips: string[];
  loopback: boolean;
  php_version?: string | null;
  sapi?: string | null;
}

/** Server-side grade (scanner/posture.py): exposures drive it, hardening gaps are capped. */
export interface ReportPosture {
  method: string;
  complete: boolean;
  incomplete_reason: string;
  score: number | null;
  grade: 'A' | 'B' | 'C' | 'D' | 'F' | null;
  label: string;
  headline: string;
  exposures: { count: number; proven: number; by_severity: Record<'critical' | 'high' | 'medium' | 'low', number>; checks: string[] };
  hardening: { count: number; areas: { family: string; label: string; checks: string[] }[]; penalty: number; cap: number };
  /** Version-based matches against the vulnerability catalogue (not proven). `kev` counts listed CVEs only. */
  possible_vulns?: { products: number; cves: number; kev: number };
}

export interface ScanSummary {
  posture?: ReportPosture;
  risk: Severity;
  headline: string;
  counts: {
    total: number;
    findings: number;
    affected: number;
    indicators: number;
    passed: number;
    informational: number;
  };
  severity_counts: Record<Severity, number>;
  status_counts: Record<string, number>;
  cves?: Record<string, { status: string; detail: string }>;
  findings: Check[];
  modules: string[];
  target: ScanTarget;
}

export interface LedgerInfo {
  seq: number;
  entry_hash: string;
  recorded_at: string;
  key_id: string;
  shared: boolean;
  verify_url: string | null;
  can_share: boolean;
  checkpointed: boolean;
}

export interface LedgerReceipt {
  format: string;
  seq: number;
  entry_hash: string;
  body: string;
  signature: string;
  key_id: string;
  public_key: string;
  algorithm: string;
}

export interface LedgerStatement {
  type: string;
  run_id: string;
  target: string;
  host: string;
  profile: string;
  scanned_at: string;
  finished_at: string;
  schema_version: string;
  engine_version: string;
  result: { risk: string; severity_counts: Record<string, number>; checks: Record<string, [string, string]> };
  report_sha256: string;
}

export interface LedgerVerification {
  valid: boolean;
  checks: { name: string; ok: boolean | null; detail: string }[];
  statement?: LedgerStatement;
  seq?: number;
  recorded_at?: string;
  checkpoint?: { seq: number; head: string; created_at: string } | null;
}

export interface Run {
  /** Present for the author and their teammates once the report is in the security ledger. */
  ledger?: LedgerInfo | null;
  id: string;
  created_at: string;
  finished_at: string;
  target: string;
  path: string;
  probe_path: string;
  profile?: ScanProfile;
  modules?: string[];
  authorized: boolean;
  summary: ScanSummary;
  checks: Check[];
  meta: Record<string, unknown>;
  authorization?: AuthorizationRecord;
  orchestration?: Orchestration;
  access?: ReportAccess;
}

export interface RunListItem {
  id: string;
  created_at: string;
  target: string;
  profile?: ScanProfile;
  modules?: string[];
  risk?: Severity;
  headline?: string;
  findings?: number;
  indicators?: number;
}

export interface RunSearchResult {
  run_id: string;
  target: string;
  profile?: string;
  risk?: Severity;
  headline?: string;
  findings?: number;
  created_at: string;
  matched_findings?: Array<{
    check_id: string;
    title: string;
    severity: Severity;
    cves?: string[];
  }>;
}

export interface SearchResponse {
  query: string;
  total: number;
  limit: number;
  offset: number;
  results: RunSearchResult[];
}

export interface ModuleInfo {
  id: string;
  name: string;
  category: string;
  severity: Severity;
  checks: number;
  description: string;
  cves?: string[];
  fixed_versions?: string[];
}

export interface ModulesResponse {
  profiles: Record<string, string[]>;
  modules: ModuleInfo[];
}

export interface Health {
  ok: boolean;
  service: string;
  version: string;
  time: string;
  profiles: string[];
  modules: string[];
}

export interface DocSummary {
  slug: string;
  title: string;
  summary: string;
  category: string;
  category_order: number;
  order: number;
}

export type DocBlock =
  | { type: 'paragraph'; html: string }
  | { type: 'heading'; text: string }
  | { type: 'list'; ordered: boolean; items: string[] }
  | { type: 'code'; language: string; code: string }
  | { type: 'table'; head: string[]; rows: string[][] }
  | { type: 'quote'; html: string };

export interface DocSection {
  heading: string | null;
  blocks: DocBlock[];
}

export interface DocDetail {
  slug: string;
  title: string;
  category: string;
  summary: string;
  sections: DocSection[];
}

export interface DocsResponse {
  categories: { name: string; documents: { slug: string; title: string }[] }[];
  documents: DocSummary[];
}

export interface VerifyPayload {
  target: string;
  profile: ScanProfile;
  path?: string;
  probe_path?: string;
  authorized: boolean;
  modules?: string[];
  authorization_reference?: string;
  authorization_contact?: string;
}


export type AdvisorySeverity = Severity | 'unknown';
export type AdvisoryStatus =
  | 'imported'
  | 'reviewed'
  | 'check_ready'
  | 'lab_verified'
  | 'retired';
export type AdvisorySafetyClass = 'passive' | 'active_safe' | 'lab_only';

export interface AdvisorySummary {
  cve_id: string;
  title: string;
  severity: AdvisorySeverity;
  cvss_score: number | null;
  published: string | null;
  known_exploited: boolean;
  known_ransomware: boolean;
  exploit_added: string | null;
  status: AdvisoryStatus;
  safety_class: AdvisorySafetyClass;
  check_id: string;
  products: string[];
}

export interface AdvisoryDetail extends AdvisorySummary {
  description: string;
  modified: string | null;
  cvss_vector: string;
  cwe_ids: string[];
  references: Array<{ url: string; source?: string }>;
  affected: Array<Record<string, unknown>>;
  fixed_versions: string[];
  source: string;
  source_url: string;
  required_action: string;
  kev_due_date: string | null;
  notes: string;
  epss_score?: string | null;
  epss_percentile?: string | null;
  my_sites?: AdvisorySite[];
}

export interface AdvisorySite {
  hostname: string;
  run_id: string;
  product: string;
  version: string;
  fixed_version: string | null;
  confidence: 'high' | 'medium' | 'low';
  scanned_at: string;
}

export interface VulnCve {
  cve_id: string;
  title: string;
  cvss: number | null;
  severity: string;
  kev: boolean;
  epss: number | null;
  fixed_version: string | null;
}

export interface VulnEvidence {
  product: string;
  product_name?: string;
  recommended_version?: string;
  version: string;
  confidence: 'high' | 'medium' | 'low';
  source: string;
  cves: VulnCve[];
  more?: number;
  kev_count?: number;
  catalogue?: { synced_at: string | null; stale: boolean };
}

export interface ExposureAlert {
  id: number;
  cve_id: string;
  title: string;
  hostname: string;
  reason: 'kev' | 'epss';
  epss: number | null;
  product: string;
  detected_version: string;
  fixed_version: string | null;
  run_id: string;
  created_at: string;
  read_at: string | null;
}

export interface AdvisoryStats {
  total: number;
  known_exploited: number;
  with_checks: number;
  /** CVEs with version ranges for software VulnCult fingerprints (possible, not proven). */
  version_detectable?: number;
  /** CVEs a safe proof-of-concept template can confirm. */
  proof_checks?: number;
  /** Known-exploited CVEs VulnCult can detect by version or proof. */
  kev_detectable?: number;
  check_ready: number;
  lab_verified: number;
  severity_counts: Partial<Record<AdvisorySeverity, number>>;
}

export interface AdvisoryList {
  count: number;
  limit: number;
  offset: number;
  stats: AdvisoryStats;
  results: AdvisorySummary[];
}

export type AdvisorySort = 'newest' | 'oldest' | 'cvss' | 'epss' | 'severity' | 'exploited';

export interface AdvisoryQuery {
  q?: string;
  sort?: AdvisorySort;
  severity?: string;
  status?: string;
  known_exploited?: boolean;
  has_check?: boolean;
  limit?: number;
  offset?: number;
}


export interface Plan {
  slug: string;
  name: string;
  description: string;
  price: string;
  cadence: string;
  features: string[];
  badge: string;
  cta_label: string;
  checkout_ready: boolean;
  api_access?: boolean;
  full_report?: boolean;
  featured: boolean;
}

export type OrganizationRole = 'owner' | 'admin' | 'member' | 'viewer';

export interface Organization {
  id: string;
  name: string;
  slug: string;
  description: string;
  status: 'active' | 'inactive' | 'suspended';
  ownerId: string;
  ownerName: string;
  /** Only filled in for owners and admins. */
  billingEmail: string;
  createdAt: string;
  updatedAt: string;
  role: OrganizationRole | null;
  memberCount: number;
  plan: { name: string; slug: string; status: string };
}

export interface OrganizationMember {
  id: string;
  organizationId: string;
  userId: string;
  user: {
    id: string;
    name: string;
    email: string;
  };
  role: OrganizationRole;
  status: 'active' | 'pending' | 'revoked';
  invitedBy: string | null;
  joinedAt: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface OrganizationInvitation {
  id: string;
  email: string;
  role: OrganizationRole;
  invitedBy: string | null;
  sentAt: string;
  expiresAt: string;
  organization: { id: string; name: string };
}

export interface TeamReport extends RunListItem {
  author: string;
}

export interface LeadPayload {
  name: string;
  email: string;
  company?: string;
  role?: string;
  plan?: string;
  source?: string;
  message?: string;
  consent: boolean;
  website?: string;
}

export interface LeadResponse {
  ok: boolean;
  message: string;
}


export interface LegalSummary {
  slug: string;
  title: string;
  summary: string;
  category: string;
  version: string;
}

export interface LegalDetail extends LegalSummary {
  html: string;
}

export interface ConsentResponse {
  ok: boolean;
  analytics: boolean;
}

export interface CheckoutResponse {
  url: string;
  reference?: string;
}

export interface OrchestrationAction {
  check_id: string;
  title: string;
  module: string;
  module_name: string;
  severity: Severity;
  status: CheckStatus;
  confidence: 'high' | 'medium' | 'low';
  priority_score: number;
  priority: 'P1' | 'P2' | 'P3';
  summary: string;
  remediation: string;
  evidence_digest: string;
}

export interface OrchestrationStage {
  id: string;
  label: string;
  state: 'complete' | 'attention' | 'pending';
  detail: string;
}

export interface Orchestration {
  version: string;
  mode: 'deterministic_grounded';
  generated_at: string;
  summary: {
    decision: string;
    risk: string;
    checks: number;
    failed: number;
    passed: number;
    ranked_actions: number;
  };
  coverage: {
    requested_modules: string[];
    catalog_modules: string[];
    completed_modules: string[];
    incomplete_modules: string[];
    required_checks?: number;
    completed_checks?: number;
    missing_checks: Array<{
      check_id: string;
      module: string;
      reason: string;
    }>;
    percent: number;
    missing_modules: Array<{
      id: string;
      name: string;
      category: string;
      severity: string;
      reason: string;
    }>;
  };
  stages: OrchestrationStage[];
  next_actions: OrchestrationAction[];
  skipped_checks: Array<{
    check_id: string;
    title: string;
    module: string;
    reason: string;
  }>;
  limitations: string[];
  evidence: {
    algorithm: string;
    manifest_digest: string;
    checks: Array<{ check_id: string; digest: string }>;
  };
  model_layer: {
    enabled: boolean;
    role: string;
    note: string;
  };
}

export interface AssessmentBrief {
  schema_version: string;
  mode: 'deterministic_grounded';
  run: {
    id: string;
    target: string;
    profile: string;
    created_at: string;
    authorized: boolean;
  };
  headline: string;
  executive_summary: string;
  risk: string;
  counts: {
    checks: number;
    findings: number;
    actionable: number;
    ranked_actions: number;
    passed: number;
    skipped: number;
    modules: number;
  };
  coverage: {
    percent: number;
    requested_modules: string[];
    completed_modules: string[];
    missing_modules: Array<{ id: string; name: string }>;
    skipped_checks: Array<{
      check_id: string;
      title: string;
      module: string;
      reason: string;
    }>;
  };
  review: {
    decision: string;
    stages: OrchestrationStage[];
  };
  priority_actions: Array<{
    check_id: string;
    title: string;
    module: string;
    module_name: string;
    severity: Severity;
    status: CheckStatus;
    priority: 'P1' | 'P2' | 'P3';
    priority_score: number;
    confidence: 'high' | 'medium' | 'low';
    evidence_digest: string;
    why: string;
    remediation: string;
    verification: string;
    intents: string[];
  }>;
  intents: string[];
  verification_plan: Array<{
    check_id: string;
    title: string;
    verify: string;
  }>;
  guardrails: string[];
  evidence: {
    algorithm: string;
    manifest_digest: string;
  };
  limitations: string[];
}

export interface AuthorizationRecord {
  attested: boolean;
  reference: string;
  contact: string;
  attested_at: string;
  policy_version: string;
}


export interface AccountUser {
  id: string;
  email: string;
  name: string;
  is_staff: boolean;
  email_verified: boolean;
  joined_at: string;
}

export interface AuthSession {
  authenticated: boolean;
  user: AccountUser | null;
  entitlements?: AccountEntitlements | null;
}

export interface ApiKeyRecord {
  id: string;
  name: string;
  prefix: string;
  masked: string;
  scopes: string[];
  monthly_limit: number;
  used_this_month: number;
  remaining_this_month: number;
  active: boolean;
  created_at: string;
  last_used_at: string | null;
  revoked_at: string | null;
  expires_at: string | null;
}

export interface AccountLimits {
  max_keys: number;
  monthly_requests: number;
}

export interface AccountEntitlements {
  authenticated: boolean;
  staff: boolean;
  subscriber: boolean;
  plan: string;
  plan_name: string;
  status: string;
  current_period_end: string | null;
  full_report: boolean;
  report_export?: boolean;
  api_access: boolean;
  api_monthly_limit: number;
}

export interface SubscriptionRecord {
  plan: string;
  plan_name: string;
  status: string;
  provider: string;
  monthly_amount: string;
  currency: string;
  started_on: string | null;
  current_period_end: string | null;
  cancel_at_period_end: boolean;
  cancel_requested_at: string | null;
  cancellation_reason: string;
  canceled_on: string | null;
  is_current: boolean;
  has_access: boolean;
  grace_ends_on: string | null;
  can_cancel: boolean;
  can_resume: boolean;
  can_manage_payment: boolean;
}

export interface BillingRecord {
  id: number;
  description: string;
  amount: string;
  currency: string;
  status: string;
  issued_on: string | null;
  paid_on: string | null;
  reference: string;
}

export interface CheckoutAvailability {
  plan: string;
  plan_name: string;
  price: string;
  currency: string;
  available: boolean;
  reason: string;
}

export type ExceptionKind = 'false_positive' | 'accepted_risk' | 'remediated';
export type ExceptionStatus = 'active' | 'expired' | 'revoked';

export interface FindingException {
  id: number;
  check_id: string;
  target_pattern: string;
  scope: 'finding' | 'check';
  reason: string;
  kind: ExceptionKind;
  status: ExceptionStatus;
  expires_at: string | null;
  approved_by: string;
  created_at: string;
  effective: boolean;
}

export type ScheduleFrequency = 'daily' | 'weekly' | 'monthly';
export type ScheduleStatus = 'active' | 'paused' | 'error';

export interface ScanSchedule {
  id: number;
  target: string;
  profile: string;
  modules: string[];
  path: string;
  frequency: ScheduleFrequency;
  status: ScheduleStatus;
  next_run_at: string;
  last_run_at: string | null;
  last_run_id: string | null;
  last_error: string;
  run_count: number;
  created_at: string;
}

export interface AssetRecord {
  id: number;
  kind: 'host' | 'url';
  hostname: string;
  target: string;
  label: string;
  tags: string[];
  first_seen_at: string;
  last_seen_at: string;
  last_scanned_at: string | null;
  scan_count: number;
  latest_risk: Severity;
  latest_run_id: string | null;
  authorized: boolean;
  authorization_reference: string;
}

export interface AuditEvent {
  id: number;
  action: string;
  resource_type: string;
  resource_id: string | null;
  ip: string | null;
  created_at: string;
  metadata: Record<string, unknown>;
}

export interface AuditPageResponse {
  total: number;
  limit: number;
  offset: number;
  events: AuditEvent[];
}

export interface ComplianceReport {
  disclaimer: string;
  frameworks: Array<{
    slug: string;
    name: string;
    version: string;
    url: string;
    controls: Array<{
      id: string;
      title: string;
      status: 'pass' | 'fail' | 'partial' | 'not_assessed';
      checks: Array<{ id: string; status: string; severity: Severity; strength: string }>;
    }>;
    summary: {
      total: number;
      passing: number;
      failing: number;
      partial: number;
      not_assessed: number;
    };
  }>;
}

export interface AccountResponse {
  user: AccountUser;
  profile: {
    company: string;
    terms_version: string;
    marketing_opt_in: boolean;
    email_verified: boolean;
  };
  subscription: SubscriptionRecord | null;
  entitlements: AccountEntitlements;
  keys: ApiKeyRecord[];
  reports: RunListItem[];
  reports_total: number;
  billing: BillingRecord[];
  checkout: CheckoutAvailability;
  limits: AccountLimits;
  active_key_count: number;
  organization: Organization | null;
  memberships: OrganizationMember[];
  membershipRole: OrganizationRole | null;
  /** Every organization the user belongs to, for switching. */
  organizations: { id: string; name: string; role: OrganizationRole }[];
  /** Invitations addressed to this user's email. */
  invitations: OrganizationInvitation[];
  /** Open invitations sent by the current organization (owners and admins). */
  pendingInvitations: OrganizationInvitation[];
  teamReports: TeamReport[];
  canCreateOrganization: boolean;
}

export type AssessmentJobStatus = 'queued' | 'running' | 'succeeded' | 'failed';

export interface AssessmentJob {
  id: string;
  status: AssessmentJobStatus;
  progress: number;
  stage: string;
  target: string;
  profile: ScanProfile;
  modules: string[];
  error: string;
  run_id: string | null;
  created_at: string;
  started_at: string | null;
  finished_at: string | null;
  current_module?: string;
  total_modules?: number;
  estimated_time_remaining?: number;
  modules_completed?: number;
  /** Module ids that have finished, in the order they ran. */
  completed_modules?: string[];
}

export interface CreateApiKeyResponse {
  key: ApiKeyRecord;
  secret: string;
}


export interface AnalyticsSummary {
  reports_total: number;
  targets_total: number;
  findings_active: number;
  checks_total: number;
  coverage_percent: number | null;
  scans_in_period: number;
  findings_in_period: number;
  latest_scan_at: string | null;
  api_requests: number;
  active_keys: number;
  history_truncated: boolean;
}

export interface Posture {
  score: number | null;
  grade: string;
  label: string;
}

export interface TrendPoint {
  date: string;
  scans: number;
  findings: number;
}

export interface AccountFinding {
  check_id: string;
  title: string;
  module: string;
  module_name: string;
  severity: Severity;
  status: string;
  summary: string;
  recommendation: string;
  asset_count: number;
  assets: string[];
  last_seen: string;
  run_id: string;
}

export interface AccountTarget {
  host: string;
  target: string;
  last_scan: string;
  risk: Severity;
  headline: string;
  findings: number;
  severity_counts: Record<Severity, number>;
  scans: number;
  profile: string;
  modules: string[];
  module_count: number;
  coverage: number | null;
  run_id: string;
}

export interface ModuleInsight {
  module: string;
  module_name: string;
  checks: number;
  passed: number;
  findings: number;
  assets: number;
  pass_rate: number;
  severity: Severity;
}

export interface ActivityItem {
  id: string;
  type: 'scan' | 'billing' | 'api_key';
  title: string;
  detail: string;
  at: string;
  href: string;
}

export interface AccountAnalytics {
  generated_at: string;
  period_days: number;
  preview: boolean;
  summary: AnalyticsSummary;
  posture: Posture;
  severity_counts: Record<Severity, number>;
  risk_distribution: Array<{ severity: Severity; count: number }>;
  trend: TrendPoint[];
  comparison: {
    scans_previous: number;
    findings_previous: number;
  };
  findings: AccountFinding[];
  targets: AccountTarget[];
  modules: ModuleInsight[];
  activity: ActivityItem[];
}

/* ---------------- Regulator Autopilot ---------------- */

export type CoverageLevel = 'automated' | 'partial' | 'none';
export type AutomatedStatus = 'current' | 'due_soon' | 'overdue' | 'no_evidence' | 'not_scheduled';
export type RegisterStatus = 'not_started' | 'in_progress' | 'implemented' | 'not_applicable' | 'exempt_proportionality';

export interface ComplianceFramework {
  id: string;
  name: string;
  version: string;
  source_url: string;
  tiers: Record<string, string>;
}

export interface ComplianceProgramme {
  id: number;
  framework: string;
  catalogue_version: string;
  tier: number;
  institution_type: string;
  quarter_start_month: number;
  provider_name: string;
  provider_licence_no: string;
  ai_opt_in: boolean;
  updated_at: string;
}

export interface ComplianceAsset {
  id: number;
  asset_id: number;
  hostname: string;
  target: string;
  verified_at: string | null;
  verification_method: string;
  verification_checked_at: string | null;
  verification_error: string;
  instructions: {
    dns: { name: string; type: string; value: string };
    file: { url: string; content: string };
    dns_allowed: boolean;
  };
  schedule: { id: number; status: string; next_run_at: string; last_error: string } | null;
}

export interface ComplianceRow {
  ref: string;
  title: string;
  summary: string;
  part: string;
  kind: 'testing' | 'programme';
  coverage: CoverageLevel;
  not_covered: string;
  frequency_days: number | null;
  frequency_pending: boolean;
  automated_status: AutomatedStatus | null;
  last_evidence_at: string | null;
  last_evidence_run_id: string | null;
  next_due: string | null;
  register_status: RegisterStatus;
  owner: { id: number; name: string } | null;
  notes: string;
  last_reviewed_on: string | null;
  approved_by: string;
  approved_on: string | null;
  approval_ref: string;
  proportionality: string;
}

export interface ComplianceMatrix {
  framework: { id: string; name: string; version: string; source_url: string };
  tier: number;
  as_of: string;
  rows: ComplianceRow[];
  summary: {
    total: number;
    automated_or_partial: number;
    current: number;
    due_soon: number;
    overdue: number;
    no_evidence: number;
    register: Partial<Record<RegisterStatus, number>>;
  };
}
