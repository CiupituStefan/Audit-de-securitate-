import type { Metadata } from "next";
import { notFound } from "next/navigation";
import { getTranslations, setRequestLocale } from "next-intl/server";
import { Link } from "@/i18n/navigation";
import { load } from "@/lib/audit-data";
import { clientRiskMemberships, shareable, type ClientRiskDetail, type ClientRiskList } from "@/lib/client-risk";
import { getSession } from "@/lib/server-api";
import { ClientRiskEntry } from "@/components/risks/client-risk-entry";
import { Alert } from "@/components/ui/alert";

type Props = PageProps<"/[locale]/app/client-risks/[entryId]">;
const UUID = /^[0-9a-f-]{36}$/i;

export async function generateMetadata({ params }: Props): Promise<Metadata> {
  const { locale } = await params;
  const t = await getTranslations({ locale: locale as "ro" | "en", namespace: "ClientRisks" });
  return { title: t("title"), robots: { index: false } };
}

export default async function ClientRiskPage({ params }: Props) {
  const { locale: raw, entryId } = await params;
  const locale = raw as "ro" | "en";
  setRequestLocale(locale);
  if (!UUID.test(entryId)) notFound();
  const t = await getTranslations("ClientRisks");
  const session = await getSession(locale);
  // A notification names the entry, not the organisation: ask each of the person's own.
  const orgs = clientRiskMemberships(session?.user.memberships ?? []);
  const found = await Promise.all(orgs.map((o) => load<ClientRiskDetail>(`/organizations/${o.organization_id}/client-risks/${entryId}`, locale)));
  const at = found.findIndex((r) => r.ok);
  const res = found[at];
  if (!res?.ok) {
    if (found.every((r) => !r.ok && r.status === 404)) notFound();
    return <Alert variant="error">{t("loadError")}</Alert>;
  }
  const risk = res.data;
  const orgId = orgs[at].organization_id;
  const list = risk.manage ? await load<ClientRiskList>(`/organizations/${orgId}/client-risks`, locale) : null;
  return (
    <div className="mx-auto flex max-w-4xl flex-col gap-6">
      <div className="flex flex-col gap-1">
        <Link href={`/app/client-risks?org=${orgId}`} className="text-sm text-primary hover:underline">
          {t("back")}
        </Link>
        <h1 className="text-2xl font-semibold tracking-tight break-words">
          {risk.label} · {risk.title}
        </h1>
      </div>
      <ClientRiskEntry orgId={orgId} risk={risk} others={list?.ok ? list.data.entries.filter((e) => e.id !== risk.id && shareable(e)) : []} />
    </div>
  );
}
