import type { Metadata } from "next";
import { notFound } from "next/navigation";
import { getTranslations, setRequestLocale } from "next-intl/server";
import { Link } from "@/i18n/navigation";
import { load } from "@/lib/audit-data";
import type { Methodology, MethodologyVersion } from "@/lib/risk";
import { MethodologyEditor } from "@/components/risks/methodology-editor";
import { Alert } from "@/components/ui/alert";

type Props = PageProps<"/[locale]/app/risk-methodologies/[methodologyId]">;
const UUID = /^[0-9a-f-]{36}$/i;

export async function generateMetadata({ params }: Props): Promise<Metadata> {
  const { locale } = await params;
  const t = await getTranslations({ locale: locale as "ro" | "en", namespace: "Risks" });
  return { title: t("editorTitle"), robots: { index: false } };
}

export default async function RiskMethodologyPage({ params, searchParams }: Props) {
  const { locale: raw, methodologyId } = await params;
  const locale = raw as "ro" | "en";
  setRequestLocale(locale);
  const t = await getTranslations("Risks");
  if (!UUID.test(methodologyId)) notFound();
  const sp = await searchParams;
  const wanted = Array.isArray(sp.v) ? sp.v[0] : sp.v;
  const res = await load<Methodology>(`/risk-methodologies/${methodologyId}`, locale);
  if (!res.ok && res.status === 404) notFound();
  if (!res.ok) return <Alert variant="error">{t("loadError")}</Alert>;
  const m = res.data;
  const pick =
    m.versions.find((v) => v.id === wanted) ??
    m.versions.find((v) => v.status === "DRAFT") ??
    [...m.versions].sort((a, b) => b.number - a.number)[0];
  if (!pick) notFound();
  const version = await load<MethodologyVersion>(`/risk-methodologies/${m.id}/versions/${pick.id}`, locale);
  if (!version.ok) return <Alert variant="error">{t("loadError")}</Alert>;
  return (
    <div className="mx-auto flex max-w-5xl flex-col gap-6">
      <div className="flex flex-col gap-1">
        <Link href="/app/risk-methodologies" className="text-sm text-muted-foreground hover:text-foreground">
          ← {t("libraryTitle")}
        </Link>
        <h1 className="text-2xl font-semibold tracking-tight break-words">{m.name}</h1>
        <nav aria-label={t("versions")} className="flex flex-wrap gap-2 text-sm">
          {[...m.versions]
            .sort((a, b) => a.number - b.number)
            .map((v) => (
              <Link
                key={v.id}
                href={`/app/risk-methodologies/${m.id}?v=${v.id}`}
                aria-current={v.id === pick.id ? "page" : undefined}
                className={v.id === pick.id ? "font-semibold underline" : "text-muted-foreground hover:text-foreground"}
              >
                v{v.number}
              </Link>
            ))}
        </nav>
      </div>
      <MethodologyEditor
        key={`${version.data.id}:${version.data.revision}:${version.data.status}`}
        methodology={m}
        version={version.data}
      />
    </div>
  );
}
