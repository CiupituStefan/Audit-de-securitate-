import type { Metadata } from "next";
import { notFound } from "next/navigation";
import { getTranslations, setRequestLocale } from "next-intl/server";
import { ExternalLink, Plus } from "lucide-react";
import { Link } from "@/i18n/navigation";
import { load, loadAudit } from "@/lib/audit-data";
import { buildQuery } from "@/lib/audits";
import type { Asset, Page } from "@/lib/types";
import { AssetForm } from "@/components/assets/asset-form";
import { AssetTable } from "@/components/assets/asset-table";
import { AuditHeader } from "@/components/audits/audit-header";
import { Alert } from "@/components/ui/alert";
import { buttonVariants } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";

export async function generateMetadata({ params }: PageProps<"/[locale]/app/audits/[auditId]/assets">): Promise<Metadata> {
  const { locale } = await params;
  const t = await getTranslations({ locale: locale as "ro" | "en", namespace: "Assets" });
  return { title: t("auditAssetsTitle"), robots: { index: false } };
}

export default async function AuditAssetsPage({ params, searchParams }: PageProps<"/[locale]/app/audits/[auditId]/assets">) {
  const { locale: raw, auditId } = await params;
  const locale = raw as "ro" | "en";
  setRequestLocale(locale);
  const sp = await searchParams;
  const t = await getTranslations("Assets");
  const ta = await getTranslations("Audits");
  const result = await loadAudit(auditId, locale);
  if (!result.ok && result.status === 404) notFound();
  if (!result.ok) return <Alert variant="error">{ta("loadError")}</Alert>;
  const audit = result.data;
  const closed = audit.status === "COMPLETED" || audit.status === "CANCELLED";
  const orgId = audit.client_organization.id;
  const creating = sp.new === "1" && audit.permissions.manage_assets && !closed;
  const selfHref = `/app/audits/${audit.id}/assets`;

  const listRes = await load<Page<Asset>>(`/organizations/${orgId}/assets${buildQuery({ audit_id: audit.id, page_size: 200 })}`, locale);

  return (
    <div className="mx-auto flex max-w-6xl flex-col gap-6">
      <AuditHeader audit={audit} />
      <div className="flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between">
        <div className="flex flex-col gap-1">
          <h2 className="text-lg font-semibold">{t("auditAssetsTitle")}</h2>
          <p className="text-sm text-muted-foreground">{t("subtitle")}</p>
        </div>
        <div className="flex flex-wrap gap-2">
          {audit.viewer_side !== "platform" ? (
            <Link href={`/app/assets${buildQuery({ org: orgId })}`} className={buttonVariants({ variant: "outline", size: "sm" })}>
              <ExternalLink aria-hidden />
              {t("openInventory")}
            </Link>
          ) : null}
          {audit.permissions.manage_assets && !closed && !creating ? (
            <Link href={`${selfHref}?new=1`} className={buttonVariants({ size: "sm" })}>
              <Plus aria-hidden />
              {t("add")}
            </Link>
          ) : null}
        </div>
      </div>

      {creating ? (
        <Card>
          <CardHeader>
            <CardTitle>{t("addTitle")}</CardTitle>
          </CardHeader>
          <CardContent>
            <AssetForm
              organizationId={orgId}
              audits={[{ id: audit.id, reference: audit.reference, title: audit.title }]}
              defaultAuditId={audit.id}
              returnHref={selfHref}
            />
          </CardContent>
        </Card>
      ) : null}

      {!listRes.ok ? (
        <Alert variant="error">{t("loadError")}</Alert>
      ) : listRes.data.items.length === 0 ? (
        <Card>
          <CardContent className="p-6 text-sm text-muted-foreground">{t("auditEmpty")}</CardContent>
        </Card>
      ) : (
        <Card>
          <AssetTable assets={listRes.data.items} canVerify={audit.permissions.verify_assets && !closed} />
        </Card>
      )}
    </div>
  );
}
