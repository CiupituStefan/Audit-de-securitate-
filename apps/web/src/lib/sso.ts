// Types and pure helpers for single sign-on (Sprint 13). Mirrors apps/api/app/schemas/sso.py.
import { MEMBERS_MANAGE_ROLES } from "./roles";
import type { DomainVerification, Membership, UserRef } from "./types";

export const SSO_ERRORS = [
  "cancelled",
  "attempt_invalid",
  "connection_changed",
  "address_refused",
  "provider_unavailable",
  "provider_invalid",
  "code_refused",
  "token_invalid",
  "email_missing",
  "email_unverified",
  "email_domain",
  "account_refused",
] as const;
export type SsoErrorCode = (typeof SSO_ERRORS)[number];

export const SSO_EVENTS = [
  "created",
  "edited",
  "tested",
  "test_failed",
  "approved",
  "replaced",
  "discarded",
  "disabled",
  "requirement_lifted",
  "linked",
  "unlinked",
] as const;
export type SsoEventName = (typeof SSO_EVENTS)[number];

export type ConnectionStatus = "DRAFT" | "ACTIVE" | "REPLACED" | "DISABLED" | "DISCARDED";
export type LinkMethod = "invitation" | "confirmed";

export interface SsoConnection {
  id: string;
  number: number;
  status: ConnectionStatus;
  display_name: string;
  issuer: string;
  client_id: string;
  secret_expires_on: string | null;
  domains: { domain: string; proven_until: string | null }[];
  sso_required: boolean;
  author: UserRef | null;
  created_at: string;
  tested_at: string | null;
  tested_by: UserRef | null;
  last_test_error: SsoErrorCode | null;
  approved_by: UserRef | null;
  approved_at: string | null;
  closed_by: UserRef | null;
  closed_at: string | null;
  version: number;
  can_approve: boolean;
}

export interface LinkedMember {
  user: UserRef;
  is_admin: boolean;
  identity_id: string | null;
  company_email: string | null;
  method: LinkMethod | null;
  linked_at: string | null;
  last_login_at: string | null;
}

export interface SsoOverview {
  redirect_uri: string;
  required: boolean;
  administrators: number;
  active: SsoConnection | null;
  draft: SsoConnection | null;
  previous: SsoConnection[];
  domains: DomainVerification[];
  members: LinkedMember[];
  history: { id: string; action: SsoEventName; actor: UserRef | null; details: Record<string, unknown>; created_at: string }[];
}

export interface PendingLink {
  organization_name: string;
  connection_name: string;
  company_email: string;
}

export interface MySession {
  id: string;
  current: boolean;
  auth_method: "password" | "sso";
  /** Null: opened before it was noted. */
  mfa_method: "totp" | "recovery_code" | "key" | "passkey" | null;
  organization_name: string | null;
  created_at: string;
  last_seen_at: string;
  expires_at: string;
  ip_address: string | null;
  user_agent: string | null;
}

export interface MyIdentity {
  id: string;
  organization_name: string;
  company_email: string;
  linked_at: string;
  last_login_at: string | null;
}

/** Organisations whose connection the person administers (UI hint; the API decides). */
export function ssoMemberships(memberships: Membership[]): Membership[] {
  return memberships.filter((m) => MEMBERS_MANAGE_ROLES.includes(m.role));
}

/** "a.ro, b.ro" or one per line: lower case, no duplicates, no leading "@". */
export function parseDomains(text: string): string[] {
  const parts = text.split(/[\s,;]+/).map((d) => d.trim().toLowerCase().replace(/^@/, ""));
  return [...new Set(parts.filter(Boolean))];
}

/** The request body. The secret is sent only when typed: left empty, the API keeps the one
 * stored for the same issuer and client. */
export function connectionBody(v: Record<string, string>, version?: number): Record<string, unknown> {
  return {
    display_name: v.display_name,
    issuer: v.issuer,
    client_id: v.client_id,
    ...(v.client_secret ? { client_secret: v.client_secret } : {}),
    secret_expires_on: v.secret_expires_on || null,
    domains: parseDomains(v.domains ?? ""),
    sso_required: v.sso_required === "true",
    ...(version === undefined ? {} : { version }),
  };
}

/**
 * The address of a redirect answered by the API, if it stays on this site. The proxy
 * forwards nothing else: a redirect elsewhere would make this origin an open redirector.
 */
export function localRedirect(location: string | null): string | null {
  return location && /^\/(?![/\\])[\x21-\x5b\x5d-\x7e]*$/.test(location) ? location : null;
}

const BROWSERS: [RegExp, string][] = [
  [/Edg\//, "Edge"],
  [/OPR\//, "Opera"],
  [/Firefox\//, "Firefox"],
  [/Chrome\//, "Chrome"],
  [/Safari\//, "Safari"],
];
const SYSTEMS: [RegExp, string][] = [
  [/Android/, "Android"],
  [/iPhone|iPad/, "iOS"],
  [/Windows/, "Windows"],
  [/Mac OS X/, "macOS"],
  [/Linux/, "Linux"],
];

/** "Firefox, Windows": a hint for recognising a session, not proof of anything. */
export function deviceName(userAgent: string | null): string | null {
  const find = (list: [RegExp, string][]) => list.find(([re]) => re.test(userAgent ?? ""))?.[1];
  return [find(BROWSERS), find(SYSTEMS)].filter(Boolean).join(", ") || null;
}
