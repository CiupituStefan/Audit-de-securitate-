import type { Metadata } from "next";
import { getTranslations, setRequestLocale } from "next-intl/server";
import { getSession } from "@/lib/server-api";
import { loadProviderOptions } from "@/lib/provider-options";
import { auditManagerMemberships } from "@/lib/audits";
import { AuditForm } from "@/components/audits/audit-form";
import { PageHeader } from "@/components/dashboard/page-header";
import { Alert } from "@/components/ui/alert";
import { Card, CardContent } from "@/components/ui/card";

export async function generateMetadata({ params }: PageProps<"/[locale]/app/audits/new">): Promise<Metadata> {
  const { locale } = await params;
  const t = await getTranslations({ locale: locale as "ro" | "en", namespace: "AuditForm" });
  return { title: t("createTitle"), robots: { index: false } };
}

export default async function NewAuditPage({ params }: PageProps<"/[locale]/app/audits/new">) {
  const { locale: raw } = await params;
  const locale = raw as "ro" | "en";
  setRequestLocale(locale);
  const t = await getTranslations("AuditForm");
  const session = await getSession(locale);
  const memberships = session?.user.memberships ?? [];
  // UI convenience only: the API enforces audit:manage on the provider organisation.
  if (auditManagerMemberships(memberships).length === 0) {
    return <Alert variant="warning">{t("notAllowed")}</Alert>;
  }
  const providers = await loadProviderOptions(memberships, locale);
  return (
    <div className="mx-auto flex max-w-3xl flex-col gap-6">
      <PageHeader title={t("createTitle")} subtitle={t("createSubtitle")} />
      {providers === null ? (
        <Alert variant="error">{t("loadError")}</Alert>
      ) : (
        <Card>
          <CardContent className="pt-6">
            <AuditForm mode="create" providers={providers} />
          </CardContent>
        </Card>
      )}
    </div>
  );
}
