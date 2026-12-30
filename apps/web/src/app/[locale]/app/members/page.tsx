import type { Metadata } from "next";
import { getTranslations, setRequestLocale } from "next-intl/server";
import { Link } from "@/i18n/navigation";
import { getSession } from "@/lib/server-api";
import { load } from "@/lib/audit-data";
import { MEMBERS_MANAGE_ROLES, MEMBERS_READ_ROLES, ROLES_BY_KIND } from "@/lib/roles";
import type { Member } from "@/lib/types";
import { cn } from "@/lib/utils";
import { PageHeader } from "@/components/dashboard/page-header";
import { MemberManager } from "@/components/members/member-manager";
import { Alert } from "@/components/ui/alert";

export async function generateMetadata({ params }: PageProps<"/[locale]/app/members">): Promise<Metadata> {
  const { locale } = await params;
  const t = await getTranslations({ locale: locale as "ro" | "en", namespace: "Members" });
  return { title: t("title"), robots: { index: false } };
}

export default async function MembersPage({ params, searchParams }: PageProps<"/[locale]/app/members">) {
  const { locale: raw } = await params;
  const locale = raw as "ro" | "en";
  setRequestLocale(locale);
  const sp = await searchParams;
  const t = await getTranslations("Members");
  const session = await getSession(locale);
  // UI convenience only: the API checks members:read / members:manage on every call.
  const orgs = (session?.user.memberships ?? []).filter((m) => MEMBERS_READ_ROLES.includes(m.role));
  if (orgs.length === 0) {
    return (
      <div className="mx-auto flex max-w-5xl flex-col gap-6">
        <PageHeader title={t("title")} subtitle={t("subtitle")} />
        <Alert variant="info">{t("noAccess")}</Alert>
      </div>
    );
  }
  const requested = typeof sp.org === "string" ? sp.org : undefined;
  const current = orgs.find((m) => m.organization_id === requested) ?? orgs[0];
  const res = await load<Member[]>(`/organizations/${current.organization_id}/members`, locale);
  const canManage = MEMBERS_MANAGE_ROLES.includes(current.role);
  const grantable = ROLES_BY_KIND[current.organization_kind].filter((r) => r !== "org_admin" || current.role === "org_admin");

  return (
    <div className="mx-auto flex max-w-5xl flex-col gap-6">
      <PageHeader title={t("title")} subtitle={t("subtitle")} />
      {orgs.length > 1 ? (
        <nav aria-label={t("organization")} className="flex flex-wrap gap-2">
          {orgs.map((m) => (
            <Link
              key={m.organization_id}
              href={`/app/members?org=${m.organization_id}`}
              aria-current={m.organization_id === current.organization_id ? "page" : undefined}
              className={cn(
                "rounded-full border px-3 py-1 text-sm",
                m.organization_id === current.organization_id ? "border-primary bg-accent font-medium" : "text-muted-foreground hover:text-foreground",
              )}
            >
              {m.organization_name}
            </Link>
          ))}
        </nav>
      ) : null}
      {res.ok ? (
        <MemberManager
          orgId={current.organization_id}
          orgName={current.organization_name}
          members={res.data}
          canManage={canManage}
          grantableRoles={[...grantable]}
          currentUserId={session?.user.id ?? ""}
          hasPassword={session?.user.has_password ?? true}
          key={current.organization_id}
        />
      ) : (
        <Alert variant="error">{t("loadError")}</Alert>
      )}
    </div>
  );
}
