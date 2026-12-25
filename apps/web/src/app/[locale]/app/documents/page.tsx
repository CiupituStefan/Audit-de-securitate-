import type { Metadata } from "next";
import { getTranslations, setRequestLocale } from "next-intl/server";
import { load } from "@/lib/audit-data";
import { libraryMemberships, type LibraryDocument, type PendingApproval } from "@/lib/library";
import { getSession } from "@/lib/server-api";
import { DocumentLibrary } from "@/components/library/document-library";
import { Alert } from "@/components/ui/alert";

type Props = PageProps<"/[locale]/app/documents">;
const one = (v: string | string[] | undefined) => (Array.isArray(v) ? v[0] : v);

export async function generateMetadata({ params }: Props): Promise<Metadata> {
  const { locale } = await params;
  const t = await getTranslations({ locale: locale as "ro" | "en", namespace: "Documents" });
  return { title: t("libraryTitle"), robots: { index: false } };
}

export default async function DocumentLibraryPage({ params, searchParams }: Props) {
  const { locale: raw } = await params;
  const locale = raw as "ro" | "en";
  setRequestLocale(locale);
  const t = await getTranslations("Documents");
  const session = await getSession(locale);
  // UI hint only: the API answers 404 outside the caller's client organisations.
  const orgs = libraryMemberships(session?.user.memberships ?? []).map((m) => ({ id: m.organization_id, name: m.organization_name }));
  const sp = await searchParams;
  const wanted = one(sp.org);
  const orgId = orgs.find((o) => o.id === wanted)?.id ?? orgs[0]?.id;
  const includeArchived = one(sp.archived) === "1";
  const header = (
    <div className="flex flex-col gap-1">
      <h1 className="text-2xl font-semibold tracking-tight">{t("libraryTitle")}</h1>
      <p className="text-sm text-muted-foreground">{t("librarySubtitle")}</p>
    </div>
  );
  if (!orgId)
    return (
      <div className="mx-auto flex max-w-6xl flex-col gap-6">
        {header}
        <Alert variant="info">{t("noLibraryAccess")}</Alert>
      </div>
    );
  const [docs, approvals] = await Promise.all([
    load<LibraryDocument[]>(`/organizations/${orgId}/library/documents${includeArchived ? "?include_archived=true" : ""}`, locale),
    load<PendingApproval[]>(`/organizations/${orgId}/library/pending-approvals`, locale),
  ]);
  return (
    <div className="mx-auto flex max-w-6xl flex-col gap-6">
      {header}
      <Alert variant="info">{t("libraryNotice")}</Alert>
      {docs.ok ? (
        <DocumentLibrary
          documents={docs.data}
          orgs={orgs}
          orgId={orgId}
          approvals={approvals.ok ? approvals.data : []}
          today={new Date().toISOString().slice(0, 10)}
          includeArchived={includeArchived}
        />
      ) : (
        <Alert variant="error">{t("loadError")}</Alert>
      )}
    </div>
  );
}
