import type { Metadata } from "next";
import { notFound } from "next/navigation";
import { getTranslations, setRequestLocale } from "next-intl/server";
import { ArrowLeft } from "lucide-react";
import { Link } from "@/i18n/navigation";
import { load } from "@/lib/audit-data";
import { retentionMemberships, type DisposalListDetail } from "@/lib/retention";
import { getSession } from "@/lib/server-api";
import { DisposalListView } from "@/components/retention/disposal-list";
import { Alert } from "@/components/ui/alert";

type Props = PageProps<"/[locale]/app/retention/lists/[listId]">;
const UUID = /^[0-9a-f-]{36}$/i;

export async function generateMetadata({ params }: Props): Promise<Metadata> {
  const { locale } = await params;
  const t = await getTranslations({ locale: locale as "ro" | "en", namespace: "Retention" });
  return { title: t("listsTitle"), robots: { index: false } };
}

export default async function DisposalListPage({ params, searchParams }: Props) {
  const { locale: raw, listId } = await params;
  const locale = raw as "ro" | "en";
  setRequestLocale(locale);
  const t = await getTranslations("Retention");
  const session = await getSession(locale);
  const providers = retentionMemberships(session?.user.memberships ?? []).filter((m) => m.organization_kind === "provider");
  const wanted = (await searchParams).org;
  const org = providers.find((o) => o.organization_id === (Array.isArray(wanted) ? wanted[0] : wanted)) ?? providers[0];
  if (!UUID.test(listId) || !org) notFound();
  const res = await load<DisposalListDetail>(`/organizations/${org.organization_id}/retention/lists/${listId}`, locale);
  if (!res.ok && res.status === 404) notFound();
  return (
    <div className="mx-auto flex max-w-6xl flex-col gap-4">
      <Link href={`/app/retention?org=${org.organization_id}`} className="inline-flex w-fit items-center gap-1 text-sm text-muted-foreground hover:text-foreground">
        <ArrowLeft aria-hidden className="size-4" /> {t("back")}
      </Link>
      {res.ok ? <DisposalListView orgId={org.organization_id} list={res.data} /> : <Alert variant="error">{t("loadError")}</Alert>}
    </div>
  );
}
