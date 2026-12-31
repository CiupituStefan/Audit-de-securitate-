// Types mirroring the FastAPI schemas (apps/api/app/schemas). Keep in sync.
export type Role =
  | "org_admin"
  | "lead_auditor"
  | "auditor"
  | "client_admin"
  | "client_user"
  | "viewer";
export type OrganizationKind = "provider" | "client";
export type AuthStatus = "authenticated" | "mfa_required" | "mfa_enrollment_required";

export interface Membership {
  organization_id: string;
  organization_name: string;
  organization_kind: OrganizationKind;
  role: Role;
}

export interface User {
  id: string;
  email: string;
  full_name: string;
  locale: "ro" | "en";
  is_platform_admin: boolean;
  mfa_enabled: boolean;
  created_at: string;
  memberships: Membership[];
  /** False for people who joined through single sign-on and never chose a password. */
  has_password: boolean;
}

export interface SsoOrganization {
  organization_id: string;
  organization_name: string;
}

export interface SessionInfo {
  status: AuthStatus;
  user: User;
  csrf_token: string | null;
  expires_at: string;
  auth_method: "password" | "sso";
  /** The only organisation a session opened with the company account reaches. */
  sso_organization: SsoOrganization | null;
  /** Organisations this password session leaves closed. */
  sso_required: SsoOrganization[];
  /** Sprint 22: a key can take the place of the code; it has to; only the settings are open,
   * because administrators need one and this session began without it. */
  has_keys: boolean;
  codes_off: boolean;
  key_required: boolean;
}

export interface Organization {
  id: string;
  name: string;
  slug: string;
  kind: OrganizationKind;
  country_code: string | null;
  is_active: boolean;
  created_at: string;
}

export interface DashboardSummary {
  organization: Organization;
  role: Role | null;
  member_count: number;
  members_without_mfa: number;
  security_events_24h: number;
  failed_logins_24h: number;
}

export interface ApiErrorBody {
  error: {
    code: string;
    message: string;
    fields?: { field: string; code: string; message: string }[];
  };
}

// ---------------------------------------------------------------------------
// Sprint 02 — audit management (apps/api/app/schemas/audits.py, assets.py)
// ---------------------------------------------------------------------------

export const AUDIT_STATUSES = [
  "DRAFT",
  "PENDING_APPROVAL",
  "APPROVED",
  "IN_PROGRESS",
  "EVIDENCE_COLLECTION",
  "REVIEW",
  "COMPLETED",
  "CANCELLED",
] as const;
export type AuditStatus = (typeof AUDIT_STATUSES)[number];
export type ScopeStatus = "DRAFT" | "SUBMITTED" | "APPROVED" | "REJECTED" | "SUPERSEDED";
export type AuthorizationStatus = "DRAFT" | "APPROVED" | "REVOKED";
export type AuthorizationEffectiveStatus = "DRAFT" | "NOT_YET_VALID" | "ACTIVE" | "EXPIRED" | "REVOKED";

export const FRAMEWORKS = [
  "iso_27001",
  "iso_27002",
  "nis2",
  "gdpr",
  "dora",
  "pci_dss",
  "soc2",
  "nist_csf",
  "cis_controls",
  "owasp_asvs",
  "owasp_top10",
] as const;
export type Framework = (typeof FRAMEWORKS)[number];

export const ASSET_TYPES = [
  "server",
  "workstation",
  "network_device",
  "web_application",
  "api",
  "database",
  "cloud_service",
  "domain",
  "mobile_device",
  "other",
] as const;
export type AssetType = (typeof ASSET_TYPES)[number];
export const ASSET_ENVIRONMENTS = ["production", "test", "development"] as const;
export type AssetEnvironment = (typeof ASSET_ENVIRONMENTS)[number];
export const CRITICALITIES = ["low", "medium", "high", "critical"] as const;
export type Criticality = (typeof CRITICALITIES)[number];
export type AssetSource = "client_declared" | "auditor_documented" | "technical_discovery";
export type VerificationStatus = "unverified" | "verified";

export interface OrgRef {
  id: string;
  name: string;
}

export interface UserRef {
  id: string;
  full_name: string;
  email: string;
}

export interface Page<T> {
  items: T[];
  total: number;
  page: number;
  page_size: number;
}

export interface Audit {
  id: string;
  reference: string;
  title: string;
  description: string | null;
  status: AuditStatus;
  provider_organization: OrgRef;
  client_organization: OrgRef;
  lead_auditor: UserRef;
  start_date: string | null;
  end_date: string | null;
  status_changed_at: string | null;
  cancellation_reason: string | null;
  created_at: string;
  updated_at: string;
}

export interface AuditPermissions {
  manage: boolean;
  manage_scope: boolean;
  approve_scope: boolean;
  manage_authorization: boolean;
  approve_authorization: boolean;
  manage_assets: boolean;
  verify_assets: boolean;
  manage_team: boolean;
  review: boolean;
  technical_execute: boolean;
  technical_stop: boolean;
  technical_consent: boolean;
  review_findings: boolean;
  manage_reports: boolean;
  assess_compliance: boolean;
  // Sprint 07 — UI hints only; the API re-checks every operation.
  manage_tasks?: boolean;
  work_tasks?: boolean;
  manage_calendar?: boolean;
  manage_requests?: boolean;
  respond_requests?: boolean;
  post_messages?: boolean;
  remediate?: boolean;
  manage_questionnaires?: boolean;
  answer_questionnaires?: boolean;
  // Sprint 09 — risk register (UI hints only).
  manage_risks?: boolean;
  approve_risks?: boolean;
  respond_risks?: boolean;
  // Sprint 10 — client document library (UI hints only).
  manage_documents?: boolean;
  review_documents?: boolean;
  // Sprint 11 — formal contestation of findings (UI hints only).
  contest_findings?: boolean;
  respond_contestations?: boolean;
  decide_contestations?: boolean;
}

export interface AuditDetail extends Audit {
  viewer_side: "provider" | "client" | "platform";
  permissions: AuditPermissions;
  allowed_transitions: AuditStatus[];
  progress: AuditStatus[];
  scope: { approved_version: number | null; open_version: number | null; open_status: ScopeStatus | null };
  authorization: { total: number; active_until: string | null };
  legal_holds?: LegalHoldFlag[];
}

/** Sprint 12: an active hold, without its reason. */
export interface LegalHoldFlag {
  label: string;
  scope: "audit" | "client";
  since: string;
}

export interface HistoryItem {
  id: number;
  occurred_at: string;
  action: string;
  /** What happened, in the reader's language. */
  what: string;
  outcome: "success" | "failure" | "denied";
  actor_kind: "person" | "platform_admin" | "other" | "nobody";
  /** As it was at that moment; the other one is today's, when it changed since. */
  actor_name: string | null;
  actor_name_now?: string | null;
  actor_name_unsure?: boolean;
  actor_organization: string | null;
  /** Only of the reader's own organisation. */
  actor_email: string | null;
  details: Record<string, unknown>;
}

export interface GateResult {
  allowed: boolean;
  checks: { code: string; passed: boolean }[];
  scope_version_id: string | null;
  authorization_id: string | null;
  assets: { asset_id: string; asset_name: string; allowed: boolean; failed_checks: string[] }[];
  scanners_available: boolean;
}

export const SCOPE_LIST_FIELDS = [
  "systems",
  "infrastructure",
  "locations",
  "networks",
  "domains",
  "cloud_services",
  "exclusions",
] as const;
export type ScopeListField = (typeof SCOPE_LIST_FIELDS)[number];
export const SCOPE_TEXT_FIELDS = ["objectives", "methodology", "limitations"] as const;
export type ScopeTextField = (typeof SCOPE_TEXT_FIELDS)[number];

export interface ScopeVersion extends Record<ScopeListField, string[]> {
  id: string;
  version: number;
  status: ScopeStatus;
  objectives: string | null;
  limitations: string | null;
  methodology: string | null;
  frameworks: string[]; // built-in keys or an organisation's own (Sprint 17)
  change_summary: string | null;
  created_by: UserRef | null;
  submitted_by: UserRef | null;
  submitted_at: string | null;
  decided_by: UserRef | null;
  decided_at: string | null;
  decision_note: string | null;
  created_at: string;
  updated_at: string;
}

export interface AssetRef {
  id: string;
  name: string;
  asset_type: AssetType;
  ip_address: string | null;
  hostname: string | null;
}

export interface AuthorizationDocument {
  id: string;
  version: number;
  filename: string;
  content_type: string;
  size_bytes: number;
  sha256: string;
  uploaded_by: UserRef | null;
  uploaded_at: string;
  scan_status: DocumentScanStatus;
  scanned_at: string | null;
  scan_engine: string | null;
  scan_signature: string | null;
  disposed_at?: string | null;
}

export type DocumentScanStatus = "pending" | "clean" | "infected" | "error";

export interface Authorization {
  id: string;
  version: number;
  status: AuthorizationStatus;
  effective_status: AuthorizationEffectiveStatus;
  scope_version_id: string;
  scope_version: number;
  client_signatory_name: string;
  client_signatory_title: string | null;
  client_signatory_email: string | null;
  provider_responsible: UserRef;
  issued_on: string;
  valid_from: string;
  valid_until: string;
  operational_restrictions: string | null;
  notes: string | null;
  assets: AssetRef[];
  documents: AuthorizationDocument[];
  created_by: UserRef | null;
  submitted_by: UserRef | null;
  submitted_at: string | null;
  approved_by: UserRef | null;
  approved_at: string | null;
  revoked_by: UserRef | null;
  revoked_at: string | null;
  revocation_reason: string | null;
  created_at: string;
}

export interface Asset {
  id: string;
  organization_id: string;
  audit_id: string | null;
  name: string;
  asset_type: AssetType;
  description: string | null;
  ip_address: string | null;
  hostname: string | null;
  operating_system: string | null;
  environment: AssetEnvironment;
  criticality: Criticality;
  owner_name: string | null;
  owner_email: string | null;
  source: AssetSource;
  verification_status: VerificationStatus;
  last_verified_at: string | null;
  verification_method: string | null;
  created_at: string;
  updated_at: string;
}

export interface Member {
  user_id: string;
  email: string;
  full_name: string;
  role: Role;
  mfa_enabled: boolean;
  is_active: boolean;
  joined_at: string;
  membership_active: boolean;
  invitation_pending: boolean;
}

// ---------------------------------------------------------------------------
// Sprint 03 — teams, notifications, administration, ownership verification
// ---------------------------------------------------------------------------

export const TEAM_ROLES = [
  "lead_auditor",
  "auditor",
  "technical_specialist",
  "compliance_specialist",
  "reviewer",
  "observer",
] as const;
export type TeamRole = (typeof TEAM_ROLES)[number];
export const ASSIGNABLE_TEAM_ROLES = TEAM_ROLES.filter((r) => r !== "lead_auditor");

export interface TeamMember {
  id: string;
  user: UserRef;
  role: TeamRole;
  permissions: string[];
  added_by: UserRef | null;
  created_at: string;
  // Sprint 07
  responsibilities?: string | null;
  domains?: string[];
  starts_on?: string | null;
  ends_on?: string | null;
  status?: "active" | "suspended" | "withdrawn";
  status_reason?: string | null;
  status_changed_at?: string | null;
  effective?: boolean;
}

export interface TeamEvent {
  id: string;
  member: UserRef;
  action: string;
  actor: UserRef | null;
  from_status: string | null;
  to_status: string | null;
  note: string | null;
  details: Record<string, unknown>;
  created_at: string;
}

export const NOTIFICATION_KINDS = [
  "audit_assigned",
  "scope_submitted",
  "scope_approved",
  "scope_rejected",
  "authorization_submitted",
  "authorization_approved",
  "authorization_revoked",
  "authorization_expiring",
  "document_infected",
  "audit_status_changed",
  "vuln_remediation_required",
  "vuln_ready_for_retest",
  "vuln_exception_requested",
  "vuln_exception_expired",
  "vuln_exception_review_due",
  // Sprint 07 — audit operations
  "task_assigned",
  "deadline_approaching",
  "document_requested",
  "document_received",
  "evidence_rejected",
  "finding_confirmed",
  "remediation_overdue",
  "retest_required",
  "report_ready",
  "approval_required",
  "message_received",
  "meeting_scheduled",
  "meeting_cancelled",
  // Sprint 08 — questionnaires
  "questionnaire_sent",
  "questionnaire_submitted",
  "questionnaire_returned",
  "questionnaire_completed",
  // Sprint 09 — risk register
  "risk_register_shared",
  "risk_acceptance_requested",
  "risk_acceptance_decided",
  "risk_update_submitted",
  "risk_treatment_due",
  // Sprint 10 — client document library
  "document_shared",
  "document_share_approval",
  "document_share_decided",
  "document_review_due",
  "document_expiring",
  "document_share_expired",
  // Sprint 11 — formal contestation of findings
  "contestation_opened",
  "contestation_info_requested",
  "contestation_info_supplied",
  "contestation_responded",
  "contestation_decided",
  "contestation_withdrawn",
  "contestation_due",
  "contestation_overdue",
  "retention_list_ready",
  "retention_approval_required",
  "retention_disposed",
  "legal_hold_placed",
  "legal_hold_released",
  // Sprint 13 — single sign-on
  "sso_approval_required",
  "sso_activated",
  "sso_disabled",
  "sso_expiring",
  "sso_failures",
  "sso_recovery_used",
  "sso_linked",
  // Sprint 14 — a client's risks across audits
  "client_risks_received",
  "client_risk_assigned",
  "client_risk_due",
  "client_risk_update",
  "client_risk_owner_missing",
  "client_risks_shared",
  "risk_acceptance_expiring",
  "risk_acceptance_expired",
  // Sprint 16 — a client's problems to fix across audits
  "client_fixes_received",
  "client_fix_assigned",
  "client_fix_due",
  "client_fix_update",
  "client_fix_owner_missing",
  "client_fixes_shared",
  "client_fix_checked",
  "client_fix_kev",
  "client_fix_ready",
  // Sprint 17 — a client's own list of controls
  "control_list_offered",
  // Sprint 18 — a client's copy of its data and the planned end of its access
  "data_export_requested",
  "data_export_ready",
  "data_export_failed",
  "relationship_ending",
  "relationship_continues",
  // Sprint 19 — people who leave
  "work_handed_over",
  "work_without_owner",
  "person_removal_requested",
  "person_removal_prepared",
  "person_removal_blocked",
  // Sprint 20 — what an organisation's administrators are told about its accounts
  "admin_added",
  "member_mfa_reset",
  "member_account_locked",
  "many_downloads",
  // Sprint 21 — a person's own account and platform administrators
  "member_name_changed",
  "member_email_changed",
  "recovery_codes_low",
  "platform_admin_proposed",
  "platform_admin_offered",
  "platform_admin_changed",
] as const;
export type NotificationKind = (typeof NOTIFICATION_KINDS)[number];

export interface AppNotification {
  id: string;
  kind: NotificationKind;
  text: string;
  params: Record<string, string>;
  audit_id: string | null;
  link: string | null;
  read_at: string | null;
  created_at: string;
}

export interface NotificationPage {
  items: AppNotification[];
  unread: number;
}

export interface NotificationPreference {
  kind: NotificationKind;
  in_app: boolean;
  email: boolean;
}

export interface AdminOrganization extends Organization {
  member_count: number;
  active_link_count: number;
  without_admin: boolean;
}

export interface ProviderClientLinkInfo {
  id: string;
  provider: OrgRef;
  client: OrgRef;
  created_at: string;
  created_by: UserRef | null;
  revoked_at: string | null;
  revoked_by: UserRef | null;
  revocation_reason: string | null;
}

export interface AdminUser {
  id: string;
  email: string;
  full_name: string;
  is_active: boolean;
  is_platform_admin: boolean;
  mfa_enabled: boolean;
  created_at: string;
  memberships: { organization: OrgRef; role: Role; is_active: boolean }[];
}

export interface DomainCheck {
  id: string;
  checked_at: string;
  checked_by: UserRef | null;
  outcome: "verified" | "not_found" | "mismatch" | "error" | "expired";
  query_name: string;
  resolver: string | null;
  evidence: { records?: string[]; error?: string; expected_token?: string };
}

export interface DomainVerification {
  id: string;
  domain: string;
  status: "pending" | "verified" | "expired" | "revoked";
  record_name: string;
  record_value: string;
  expires_at: string;
  verified_at: string | null;
  valid_until: string | null;
  last_checked_at: string | null;
  created_by: UserRef | null;
  created_at: string;
  checks: DomainCheck[];
}

export interface IpAttestation {
  id: string;
  cidr: string;
  status: "pending" | "confirmed" | "rejected" | "revoked" | "expired";
  document_id: string;
  document_filename: string | null;
  authorized_person_name: string;
  authorized_person_title: string | null;
  statement: string;
  submitted_by: UserRef | null;
  decided_by: UserRef | null;
  decided_at: string | null;
  decision_note: string | null;
  valid_until: string | null;
  created_at: string;
}

export interface EvidenceDocument {
  id: string;
  filename: string;
  audit_reference: string;
  authorization_version: number;
  uploaded_at: string;
}
