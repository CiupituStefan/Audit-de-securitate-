import type { Metadata } from "next";
import { getTranslations, setRequestLocale } from "next-intl/server";
import { Link } from "@/i18n/navigation";
import { getSession } from "@/lib/server-api";
import { load } from "@/lib/audit-data";
import { loadInventoryOrgs } from "@/lib/inventory-orgs";
import type { DomainVerification, EvidenceDocument, IpAttestation } from "@/lib/types";
import { cn } from "@/lib/utils";
import { PageHeader } from "@/components/dashboard/page-header";
import { DomainChallenges } from "@/components/ownership/domain-challenges";
import { IpAttestations } from "@/components/ownership/ip-attestations";
import { Alert } from "@/components/ui/alert";

export async function generateMetadata({ params }: PageProps<"/[locale]/app/ownership">): Promise<Metadata> {
  const { locale } = await params;
  const t = await getTranslations({ locale: locale as "ro" | "en", namespace: "Ownership" });
  return { title: t("title"), robots: { index: false } };
}

export default async function OwnershipPage({ params, searchParams }: PageProps<"/[locale]/app/ownership">) {
  const { locale: raw } = await params;
  const locale = raw as "ro" | "en";
  setRequestLocale(locale);
  const sp = await searchParams;
  const t = await getTranslations("Ownership");
  const session = await getSession(locale);
  const memberships = session?.user.memberships ?? [];
  const { orgs, partial } = await loadInventoryOrgs(memberships, locale);
  if (orgs.length === 0) {
    return (
      <div className="mx-auto flex max-w-5xl flex-col gap-6">
        <PageHeader title={t("title")} subtitle={t("subtitle")} />
        {partial ? <Alert variant="error">{t("loadError")}</Alert> : <Alert variant="info">{t("noOrg")}</Alert>}
      </div>
    );
  }
  const current = orgs.find((o) => o.id === sp.org) ?? orgs[0];
  const own = memberships.find((m) => m.organization_id === current.id);
  // UI hint only (ownership:manage / ownership:confirm are client-side rights).
  const canManage = own ? own.role === "org_admin" || own.role === "client_admin" : false;
  const base = `/organizations/${current.id}/ownership`;
  const [domains, ranges, documents] = await Promise.all([
    load<DomainVerification[]>(`${base}/domains`, locale),
    load<IpAttestation[]>(`${base}/ip-ranges`, locale),
    canManage ? load<EvidenceDocument[]>(`${base}/documents`, locale) : Promise.resolve(null),
  ]);

  return (
    <div className="mx-auto flex max-w-5xl flex-col gap-6">
      <PageHeader title={t("title")} subtitle={t("subtitle")} />
      <Alert variant="info">{t("noScanning")}</Alert>
      {orgs.length > 1 ? (
        <nav aria-label={t("organization")} className="flex flex-wrap gap-2">
          {orgs.map((o) => (
            <Link
              key={o.id}
              href={`/app/ownership?org=${o.id}`}
              aria-current={o.id === current.id ? "page" : undefined}
              className={cn(
                "rounded-full border px-3 py-1 text-sm",
                o.id === current.id ? "border-primary bg-accent font-medium" : "text-muted-foreground hover:text-foreground",
              )}
            >
              {o.name}
            </Link>
          ))}
        </nav>
      ) : null}
      {domains.ok ? (
        <DomainChallenges orgId={current.id} items={domains.data} canManage={canManage} />
      ) : (
        <Alert variant="error">{t("loadError")}</Alert>
      )}
      {ranges.ok ? (
        <IpAttestations
          orgId={current.id}
          items={ranges.data}
          canManage={canManage}
          documents={documents && documents.ok ? documents.data : []}
          currentUserId={session?.user.id ?? ""}
        />
      ) : (
        <Alert variant="error">{t("loadError")}</Alert>
      )}
    </div>
  );
}
