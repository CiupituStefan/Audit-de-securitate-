// Types and pure helpers for the signing settings of an audit firm. Mirrors apps/api/app/api/routes/signing.py.
import type { Member, Membership } from "./types";

export const SIGNER_RULES = ["ANY_REPORT_MANAGER", "APPROVER", "NOT_APPROVER"] as const;
export type SignerRule = (typeof SIGNER_RULES)[number];

export interface SigningPolicy {
  signer_rule: SignerRule;
  require_signer_profile: boolean;
  source: string;
}

export interface SignerProfile {
  id: string;
  user_id: string;
  provider: string;
  identifier_hint: string;
  registered_by_user_id: string;
  registered_at: string;
  revoked_at: string | null;
}

/** Audit firms whose signing settings the person may change (UI hint; the API decides). */
export function signingMemberships(memberships: Membership[]): Membership[] {
  return memberships.filter((m) => m.organization_kind === "provider" && m.role === "org_admin");
}

/** Who can still be given a certificate: active report managers without one, never oneself. */
export function signerCandidates(members: Member[], profiles: SignerProfile[], provider: string, me: string): Member[] {
  const has = new Set(profiles.filter((p) => p.provider === provider && p.revoked_at === null).map((p) => p.user_id));
  return members.filter((m) => m.user_id !== me && m.is_active && m.membership_active && m.role !== "viewer" && !has.has(m.user_id));
}
