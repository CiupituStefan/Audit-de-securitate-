import type { Metadata } from "next";
import { notFound } from "next/navigation";
import { getTranslations, setRequestLocale } from "next-intl/server";
import { Link } from "@/i18n/navigation";
import { load } from "@/lib/audit-data";
import type {
  QuestionnaireTemplate,
  TemplateVersion,
} from "@/lib/questionnaire";
import type { ComplianceCatalog } from "@/lib/reports";
import { TemplateEditor } from "@/components/questionnaires/template-editor";
import { Alert } from "@/components/ui/alert";

type Props = PageProps<"/[locale]/app/questionnaires/[templateId]">;
const UUID = /^[0-9a-f-]{36}$/i;

export async function generateMetadata({ params }: Props): Promise<Metadata> {
  const { locale } = await params;
  const t = await getTranslations({
    locale: locale as "ro" | "en",
    namespace: "Questionnaires",
  });
  return { title: t("editorTitle"), robots: { index: false } };
}

export default async function TemplateEditorPage({
  params,
  searchParams,
}: Props) {
  const { locale: raw, templateId } = await params;
  const locale = raw as "ro" | "en";
  setRequestLocale(locale);
  const t = await getTranslations("Questionnaires");
  if (!UUID.test(templateId)) notFound();
  const sp = await searchParams;
  const wanted = Array.isArray(sp.v) ? sp.v[0] : sp.v;
  const res = await load<QuestionnaireTemplate>(
    `/questionnaire-templates/${templateId}`,
    locale,
  );
  if (!res.ok && res.status === 404) notFound();
  if (!res.ok) return <Alert variant="error">{t("loadError")}</Alert>;
  const template = res.data;
  // Default: the draft being written, else the latest version.
  const pick =
    template.versions.find((v) => v.id === wanted) ??
    template.versions.find((v) => v.status === "DRAFT") ??
    [...template.versions].sort((a, b) => b.number - a.number)[0];
  if (!pick) notFound();
  const [version, catalog] = await Promise.all([
    load<TemplateVersion>(
      `/questionnaire-templates/${template.id}/versions/${pick.id}`,
      locale,
    ),
    load<ComplianceCatalog>("/compliance/catalog", locale),
  ]);
  if (!version.ok) return <Alert variant="error">{t("loadError")}</Alert>;
  return (
    <div className="mx-auto flex max-w-5xl flex-col gap-6">
      <div className="flex flex-col gap-1">
        <Link
          href="/app/questionnaires"
          className="text-sm text-muted-foreground hover:text-foreground"
        >
          ← {t("libraryTitle")}
        </Link>
        <h1 className="text-2xl font-semibold tracking-tight break-words">
          {template.name}
        </h1>
        <nav
          aria-label={t("versions")}
          className="flex flex-wrap gap-2 text-sm"
        >
          {[...template.versions]
            .sort((a, b) => a.number - b.number)
            .map((v) => (
              <Link
                key={v.id}
                href={`/app/questionnaires/${template.id}?v=${v.id}`}
                aria-current={v.id === pick.id ? "page" : undefined}
                className={
                  v.id === pick.id
                    ? "font-semibold underline"
                    : "text-muted-foreground hover:text-foreground"
                }
              >
                v{v.number}
              </Link>
            ))}
        </nav>
      </div>
      <TemplateEditor
        key={`${version.data.id}:${version.data.revision}:${version.data.status}`}
        template={template}
        version={version.data}
        frameworks={catalog.ok ? catalog.data.frameworks : []}
      />
    </div>
  );
}
