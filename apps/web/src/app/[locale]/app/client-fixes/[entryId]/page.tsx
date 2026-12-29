import type { Metadata } from "next";
import { notFound } from "next/navigation";
import { getTranslations, setRequestLocale } from "next-intl/server";
import { Link } from "@/i18n/navigation";
import { load } from "@/lib/audit-data";
import { clientFixMemberships, fixTitle, type ClientFixDetail } from "@/lib/client-fix";
import { getSession } from "@/lib/server-api";
import { ClientFixEntry } from "@/components/fixes/client-fix-entry";
import { Alert } from "@/components/ui/alert";

type Props = PageProps<"/[locale]/app/client-fixes/[entryId]">;
const UUID = /^[0-9a-f-]{36}$/i;

export async function generateMetadata({ params }: Props): Promise<Metadata> {
  const { locale } = await params;
  const t = await getTranslations({ locale: locale as "ro" | "en", namespace: "ClientFixes" });
  return { title: t("title"), robots: { index: false } };
}

export default async function ClientFixPage({ params }: Props) {
  const { locale: raw, entryId } = await params;
  const locale = raw as "ro" | "en";
  setRequestLocale(locale);
  if (!UUID.test(entryId)) notFound();
  const t = await getTranslations("ClientFixes");
  const tt = await getTranslations("Technical");
  const session = await getSession(locale);
  // A notification names the entry, not the organisation: ask each of the person's own.
  const orgs = clientFixMemberships(session?.user.memberships ?? []);
  const found = await Promise.all(orgs.map((o) => load<ClientFixDetail>(`/organizations/${o.organization_id}/client-fixes/${entryId}`, locale)));
  const at = found.findIndex((r) => r.ok);
  const res = found[at];
  if (!res?.ok) {
    if (found.every((r) => !r.ok && r.status === 404)) notFound();
    return <Alert variant="error">{t("loadError")}</Alert>;
  }
  const orgId = orgs[at].organization_id;
  return (
    <div className="mx-auto flex max-w-4xl flex-col gap-6">
      <div className="flex flex-col gap-1">
        <Link href={`/app/client-fixes?org=${orgId}`} className="text-sm text-primary hover:underline">
          {t("back")}
        </Link>
        <h1 className="text-2xl font-semibold tracking-tight break-words">
          {res.data.label} · {fixTitle(tt, res.data)}
        </h1>
      </div>
      <ClientFixEntry orgId={orgId} fix={res.data} />
    </div>
  );
}
