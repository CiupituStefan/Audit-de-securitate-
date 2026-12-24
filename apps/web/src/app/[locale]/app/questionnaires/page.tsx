import type { Metadata } from "next";
import { getTranslations, setRequestLocale } from "next-intl/server";
import { load } from "@/lib/audit-data";
import { auditManagerMemberships } from "@/lib/audits";
import type { QuestionnaireTemplate } from "@/lib/questionnaire";
import { getSession } from "@/lib/server-api";
import { TemplateLibrary } from "@/components/questionnaires/template-library";
import { Alert } from "@/components/ui/alert";

type Props = PageProps<"/[locale]/app/questionnaires">;

export async function generateMetadata({ params }: Props): Promise<Metadata> {
  const { locale } = await params;
  const t = await getTranslations({
    locale: locale as "ro" | "en",
    namespace: "Questionnaires",
  });
  return { title: t("libraryTitle"), robots: { index: false } };
}

export default async function QuestionnaireLibraryPage({ params }: Props) {
  const { locale: raw } = await params;
  const locale = raw as "ro" | "en";
  setRequestLocale(locale);
  const t = await getTranslations("Questionnaires");
  const session = await getSession(locale);
  // UI hint only: the API lists the templates of provider organisations where the
  // user's role may manage questionnaires and refuses everything else.
  const orgs = auditManagerMemberships(session?.user.memberships ?? []).map(
    (m) => ({ id: m.organization_id, name: m.organization_name }),
  );
  const res = await load<QuestionnaireTemplate[]>(
    "/questionnaire-templates?include_archived=true",
    locale,
  );
  return (
    <div className="mx-auto flex max-w-6xl flex-col gap-6">
      <div className="flex flex-col gap-1">
        <h1 className="text-2xl font-semibold tracking-tight">
          {t("libraryTitle")}
        </h1>
        <p className="text-sm text-muted-foreground">{t("librarySubtitle")}</p>
      </div>
      <Alert variant="info">{t("providerNotice")}</Alert>
      {orgs.length === 0 ? <Alert variant="info">{t("noAccess")}</Alert> : null}
      {res.ok ? (
        <TemplateLibrary templates={res.data} orgs={orgs} />
      ) : (
        <Alert variant="error">{t("loadError")}</Alert>
      )}
    </div>
  );
}
