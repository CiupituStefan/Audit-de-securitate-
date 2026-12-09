import "server-only";
import { load } from "./audit-data";
import { auditManagerMemberships, auditorMembers } from "./audits";
import type { Member, Membership, OrgRef } from "./types";
import type { ProviderOption } from "@/components/audits/audit-form";

/** Linked clients and eligible auditors for each provider organisation the user manages. */
export async function loadProviderOptions(memberships: Membership[], locale: string): Promise<ProviderOption[] | null> {
  const managed = auditManagerMemberships(memberships);
  const results = await Promise.all(
    managed.map(async (m) => {
      const [clients, members] = await Promise.all([
        load<OrgRef[]>(`/organizations/${m.organization_id}/clients`, locale),
        load<Member[]>(`/organizations/${m.organization_id}/members`, locale),
      ]);
      if (!clients.ok || !members.ok) return null;
      return {
        provider: { id: m.organization_id, name: m.organization_name },
        clients: clients.data,
        auditors: auditorMembers(members.data).map((u) => ({ id: u.user_id, full_name: u.full_name, email: u.email })),
      } satisfies ProviderOption;
    }),
  );
  return results.some((r) => r === null) ? null : (results as ProviderOption[]);
}
