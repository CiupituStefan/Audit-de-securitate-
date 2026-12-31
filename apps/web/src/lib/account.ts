import type { UserRef } from "./types";

/** Sprint 21 — a person's own account, and platform administrators (apps/api/app/schemas/account.py). */

export interface EmailChange {
  new_email: string;
  requested_at: string;
  expires_at: string;
}

export interface AccountSecurity {
  has_password: boolean;
  recovery_codes_left: number;
  recovery_codes_made_at: string | null;
  recovery_codes_few: boolean;
  /** This session began with a recovery code a short while ago: replacing what was lost needs no code. */
  recovery_sign_in: boolean;
  email_change: EmailChange | null;
  platform_admin_offer: { offered_at: string; expires_at: string } | null;
}

export interface OwnEvent {
  id: number;
  occurred_at: string;
  action: string;
  what: string;
  outcome: "success" | "failure" | "denied";
  by_administrator: boolean;
  ip_address: string | null;
  browser: string | null;
}

export const VIAS = ["application", "command_line", "earlier"] as const;
export const GRANT_OUTCOMES = ["refused", "withdrawn", "declined", "expired", "ended"] as const;

export interface PlatformAdmin {
  user: UserRef;
  email: string;
  is_active: boolean;
  is_me: boolean;
  since: string;
  via: (typeof VIAS)[number];
  proposed_by: UserRef | null;
  approved_by: UserRef | null;
}

export interface PlatformAdminProposal {
  id: string;
  state: "proposed" | "approved";
  full_name: string;
  email: string;
  new_account: boolean;
  reason: string | null;
  proposed_by: UserRef | null;
  proposed_at: string;
  approved_by: UserRef | null;
  expires_at: string | null;
  can_approve: boolean;
  mine: boolean;
}

export interface PlatformAdmins {
  administrators: PlatformAdmin[];
  proposals: PlatformAdminProposal[];
  past: {
    id: string;
    full_name: string | null;
    outcome: (typeof GRANT_OUTCOMES)[number];
    since: string | null;
    closed_at: string;
    closed_by: UserRef | null;
    reason: string | null;
  }[];
  can_propose: boolean;
  offer_days: number;
}

/** The last active administrator cannot be removed; the API decides, this only hides the button. */
export const canEnd = (a: PlatformAdmin, all: PlatformAdmin[]): boolean => all.some((o) => o.is_active && o.user.id !== a.user.id);
