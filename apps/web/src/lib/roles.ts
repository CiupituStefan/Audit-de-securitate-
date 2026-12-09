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

/** Roles with members:read / members:manage (mirrors apps/api/app/core/rbac.py). */
export const MEMBERS_READ_ROLES: readonly Role[] = ["org_admin", "lead_auditor", "client_admin"];
export const MEMBERS_MANAGE_ROLES: readonly Role[] = ["org_admin", "client_admin"];
/** Roles allowed per organisation kind (ROLES_BY_KIND in the API). */
export const ROLES_BY_KIND: Record<"provider" | "client", readonly Role[]> = {
  provider: ["org_admin", "lead_auditor", "auditor", "viewer"],
  client: ["org_admin", "client_admin", "client_user", "viewer"],
};
