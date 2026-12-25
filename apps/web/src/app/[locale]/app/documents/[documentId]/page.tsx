import type { Metadata } from "next";
import { notFound } from "next/navigation";
import { getTranslations, setRequestLocale } from "next-intl/server";
import { Link } from "@/i18n/navigation";
import { load } from "@/lib/audit-data";
import type { AuditOption, HistoryEntry, LibraryDocumentDetail } from "@/lib/library";
import type { Member, UserRef } from "@/lib/types";
import { DocumentDetail } from "@/components/library/document-detail";
import { Alert } from "@/components/ui/alert";

type Props = PageProps<"/[locale]/app/documents/[documentId]">;
const UUID = /^[0-9a-f-]{36}$/i;

export async function generateMetadata({ params }: Props): Promise<Metadata> {
  const { locale } = await params;
  const t = await getTranslations({ locale: locale as "ro" | "en", namespace: "Documents" });
  return { title: t("documentTitle"), robots: { index: false } };
}

export default async function LibraryDocumentPage({ params }: Props) {
  const { locale: raw, documentId } = await params;
  const locale = raw as "ro" | "en";
  setRequestLocale(locale);
  const t = await getTranslations("Documents");
  if (!UUID.test(documentId)) notFound();
  const res = await load<LibraryDocumentDetail>(`/library/documents/${documentId}`, locale);
  if (!res.ok && res.status === 404) notFound();
  if (!res.ok) return <Alert variant="error">{t("loadError")}</Alert>;
  const doc = res.data;
  const org = doc.organization_id;
  const [audits, history, members] = await Promise.all([
    load<AuditOption[]>(`/organizations/${org}/library/shareable-audits`, locale),
    load<HistoryEntry[]>(`/library/documents/${doc.id}/history`, locale),
    // Only client administrators may list members; others keep the current owner.
    load<Member[]>(`/organizations/${org}/members`, locale),
  ]);
  const people: UserRef[] = members.ok
    ? members.data
        .filter((m) => m.is_active && m.membership_active && (m.role === "client_admin" || m.role === "client_user"))
        .map((m) => ({ id: m.user_id, full_name: m.full_name, email: m.email }) as UserRef)
    : [];
  return (
    <div className="mx-auto flex max-w-5xl flex-col gap-6">
      <Link href={`/app/documents?org=${org}`} className="text-sm text-muted-foreground hover:underline">
        ← {t("backToLibrary")}
      </Link>
      <div className="flex flex-col gap-1">
        <h1 className="text-2xl font-semibold tracking-tight break-words" data-testid="doc-heading">
          {doc.reference} · {doc.title}
        </h1>
        {doc.description ? <p className="text-sm whitespace-pre-wrap break-words text-muted-foreground">{doc.description}</p> : null}
      </div>
      <DocumentDetail
        doc={doc}
        audits={audits.ok ? audits.data : []}
        people={people}
        history={history.ok ? history.data : []}
        today={new Date().toISOString().slice(0, 10)}
      />
    </div>
  );
}
