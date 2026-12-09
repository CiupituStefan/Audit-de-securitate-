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
}

export interface SessionInfo {
  status: AuthStatus;
  user: User;
  csrf_token: string | null;
  expires_at: string;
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

export interface AuditEvent {
  id: number;
  occurred_at: string;
  action: string;
  outcome: "success" | "failure" | "denied";
  actor_email: string | null;
  target_type: string | null;
  target_id: string | null;
  ip_address: string | null;
  details: Record<string, unknown>;
}

export interface ApiErrorBody {
  error: {
    code: string;
    message: string;
    fields?: { field: string; code: string; message: string }[];
  };
}
