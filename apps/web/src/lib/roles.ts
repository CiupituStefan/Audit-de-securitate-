import type { Membership, Role, User } from "./types";

export const AUDITOR_ROLES: readonly Role[] = ["org_admin", "lead_auditor", "auditor", "viewer"];

/** Which workspace a membership belongs to: provider orgs -> auditor, client orgs -> client. */
export function workspaceFor(m: Membership): "auditor" | "client" {
  return m.organization_kind === "provider" ? "auditor" : "client";
}

export function primaryMembership(user: User): Membership | null {
  return user.memberships[0] ?? null;
}

export function homePathFor(user: User): "/app/auditor" | "/app/client" | "/app/settings" {
  const m = primaryMembership(user);
  if (!m) return "/app/settings";
  return workspaceFor(m) === "auditor" ? "/app/auditor" : "/app/client";
}
