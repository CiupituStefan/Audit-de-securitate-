import "server-only";
import { load } from "./audit-data";
import type { Membership, OrgRef } from "./types";

/**
 * Client organisations whose inventory the user can open: their own client
 * memberships plus the clients linked to their provider organisations.
 * UI convenience only — the API resolves access again on every request.
 */
export async function loadInventoryOrgs(memberships: Membership[], locale: string): Promise<{ orgs: OrgRef[]; partial: boolean }> {
  const orgs = new Map<string, OrgRef>();
  for (const m of memberships) {
    if (m.organization_kind === "client") orgs.set(m.organization_id, { id: m.organization_id, name: m.organization_name });
  }
  const providers = memberships.filter((m) => m.organization_kind === "provider");
  const linked = await Promise.all(providers.map((m) => load<OrgRef[]>(`/organizations/${m.organization_id}/clients`, locale)));
  let partial = false;
  for (const res of linked) {
    if (res.ok) for (const o of res.data) orgs.set(o.id, o);
    else if (res.status !== 403) partial = true;
  }
  return { orgs: [...orgs.values()].sort((a, b) => a.name.localeCompare(b.name)), partial };
}
