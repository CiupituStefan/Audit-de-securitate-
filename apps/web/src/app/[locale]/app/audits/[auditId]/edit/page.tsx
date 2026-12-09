import type { Metadata } from "next";
import { notFound } from "next/navigation";
import { getTranslations, setRequestLocale } from "next-intl/server";
import { getSession } from "@/lib/server-api";
import { loadAudit } from "@/lib/audit-data";
import { loadProviderOptions } from "@/lib/provider-options";
import { AuditForm } from "@/components/audits/audit-form";
import { PageHeader } from "@/components/dashboard/page-header";
import { Alert } from "@/components/ui/alert";
import { Card, CardContent } from "@/components/ui/card";

export async function generateMetadata({ params }: PageProps<"/[locale]/app/audits/[auditId]/edit">): Promise<Metadata> {
  const { locale } = await params;
  const t = await getTranslations({ locale: locale as "ro" | "en", namespace: "AuditForm" });
  return { title: t("editTitle"), robots: { index: false } };
}

export default async function EditAuditPage({ params }: PageProps<"/[locale]/app/audits/[auditId]/edit">) {
  const { locale: raw, auditId } = await params;
  const locale = raw as "ro" | "en";
  setRequestLocale(locale);
  const t = await getTranslations("AuditForm");
  const td = await getTranslations("Audits");
  const result = await loadAudit(auditId, locale);
  if (!result.ok && result.status === 404) notFound();
  if (!result.ok) return <Alert variant="error">{td("loadError")}</Alert>;
  const audit = result.data;
  if (!audit.permissions.manage) return <Alert variant="warning">{t("notAllowed")}</Alert>;
  if (audit.status === "COMPLETED" || audit.status === "CANCELLED") return <Alert variant="warning">{t("closed")}</Alert>;
  const session = await getSession(locale);
  const providers = (await loadProviderOptions(session?.user.memberships ?? [], locale)) ?? [];
  const own = providers.filter((p) => p.provider.id === audit.provider_organization.id);
  return (
    <div className="mx-auto flex max-w-3xl flex-col gap-6">
      <PageHeader title={t("editTitle")} subtitle={`${audit.reference} · ${audit.client_organization.name}`} />
      <Card>
        <CardContent className="pt-6">
          <AuditForm mode="edit" providers={own} audit={audit} />
        </CardContent>
      </Card>
    </div>
  );
}
