import type { Metadata } from "next";
import { notFound } from "next/navigation";
import { getTranslations, setRequestLocale } from "next-intl/server";
import { Link } from "@/i18n/navigation";
import { load, loadAudit } from "@/lib/audit-data";
import { controlTitle, frameworkHref, type ControlDetail, type SourceChoices } from "@/lib/compliance";
import { ruleKey, tx, type Finding } from "@/lib/technical";
import { ControlView } from "@/components/compliance/control-view";
import { ConclusionBadge, ListLine } from "@/components/compliance/marks";
import { AuditHeader } from "@/components/audits/audit-header";
import { Alert } from "@/components/ui/alert";

type Props = PageProps<"/[locale]/app/audits/[auditId]/reports/compliance/control">;
const one = (v: string | string[] | undefined) => (Array.isArray(v) ? v[0] : v) ?? "";

export async function generateMetadata({ params }: Props): Promise<Metadata> {
  const { locale } = await params;
  const t = await getTranslations({ locale: locale as "ro" | "en", namespace: "Reports" });
  return { title: t("complianceTitle"), robots: { index: false } };
}

export default async function ControlPage({ params, searchParams }: Props) {
  const { locale: raw, auditId } = await params;
  const locale = raw as "ro" | "en";
  setRequestLocale(locale);
  const query = await searchParams;
  const t = await getTranslations("Compliance");
  const tt = await getTranslations("Technical");
  const result = await loadAudit(auditId, locale);
  if (!result.ok && result.status === 404) notFound();
  if (!result.ok) return <Alert variant="error">{t("loadError")}</Alert>;
  const audit = result.data;
  if (audit.viewer_side === "client") notFound();
  const list = one(query.list);
  const q = new URLSearchParams({ framework: one(query.framework), control_id: one(query.control), ...(list ? { list_id: list } : {}) });
  const res = await load<ControlDetail>(`/audits/${audit.id}/compliance/control?${q}`, locale);
  if (!res.ok) {
    if (res.status === 404 || res.status === 422) notFound();
    return <Alert variant="error">{t("loadError")}</Alert>;
  }
  const c = res.data;
  const [choices, findings] = c.can_assess
    ? await Promise.all([load<SourceChoices>(`/audits/${audit.id}/compliance/sources`, locale), load<Finding[]>(`/audits/${audit.id}/technical/findings`, locale)])
    : [null, null];
  return (
    <div className="mx-auto flex max-w-6xl flex-col gap-6">
      <AuditHeader audit={audit} />
      <div className="flex flex-col gap-2">
        <Link href={frameworkHref(audit.id, c.framework.key, list || null)} className="self-start text-sm text-primary hover:underline">
          {t("backToControls", { framework: c.framework.name })}
        </Link>
        <h2 className="text-lg font-semibold break-words">{controlTitle(c, locale)}</h2>
        <span>
          <ConclusionBadge status={c.status} />
        </span>
        {c.framework.current ? <ListLine list={c.framework.current} /> : null}
      </div>
      {choices && !choices.ok ? <Alert variant="error">{t("loadError")}</Alert> : null}
      <ControlView
        auditId={audit.id}
        data={c}
        choices={choices?.ok ? choices.data : null}
        findings={
          findings?.ok
            ? findings.data.map((f) => ({ id: f.id, label: `${tx(tt, `rules.${ruleKey(f.rule_id)}.title`, f.external_title ?? f.title)} · ${f.target}` }))
            : []
        }
      />
    </div>
  );
}
