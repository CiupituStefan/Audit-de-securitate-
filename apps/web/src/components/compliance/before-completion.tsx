"use client";

import { useLocale, useTranslations } from "next-intl";
import { Link } from "@/i18n/navigation";
import { controlHref, controlTitle, frameworkHref, type BeforeFramework, type Title } from "@/lib/compliance";
import { ConclusionBadge } from "./marks";

const MAX = 10;

/** Shown before an audit is completed: a list to read, not a condition. */
export function ComplianceBeforeCompletion({ auditId, data }: { auditId: string; data: BeforeFramework[] }) {
  const t = useTranslations("Compliance");
  const locale = useLocale();
  const rows = data.filter((f) => f.unassessed || f.not_assessed.length + f.no_source.length + f.source_problem.length + f.gaps.length > 0);
  if (rows.length === 0) return null;
  const controls = (f: BeforeFramework, title: string, items: { id: string; title: Title }[]) =>
    items.length === 0 ? null : (
      <details>
        <summary className="cursor-pointer">
          {title} ({items.length})
        </summary>
        <ul className="mt-1 flex flex-col gap-1 pl-4">
          {items.slice(0, MAX).map((c) => (
            <li key={c.id}>
              <Link href={controlHref(auditId, f.key, c.id)} className="break-words text-primary underline underline-offset-2 hover:no-underline">
                {controlTitle(c, locale)}
              </Link>
            </li>
          ))}
          {items.length > MAX ? (
            <li>
              <Link href={frameworkHref(auditId, f.key)} className="text-primary underline underline-offset-2 hover:no-underline">
                {t("andMore", { count: items.length - MAX })}
              </Link>
            </li>
          ) : null}
        </ul>
      </details>
    );
  return (
    <div className="flex flex-col gap-3 rounded-md border bg-muted/30 p-3 text-sm" data-testid="compliance-before-completion">
      <h3 className="font-medium">{t("beforeTitle")}</h3>
      <p className="text-muted-foreground">{t("beforeHelp")}</p>
      {rows.map((f) => (
        <div key={f.key} className="flex flex-col gap-1" data-testid={`before-${f.key}`}>
          <p className="font-medium">
            {f.name}
            {f.unassessed ? null : <span className="font-normal text-muted-foreground"> · {t("progress", { assessed: f.total - f.not_assessed.length, total: f.total })}</span>}
          </p>
          {f.unassessed ? <p className="text-warning">{t(`unassessed.${f.unassessed}`)}</p> : controls(f, t("beforeNotAssessed"), f.not_assessed)}
          {controls(f, t("beforeNoSource"), f.no_source)}
          {controls(f, t("beforeProblem"), f.source_problem)}
          {f.gaps.length > 0 ? (
            <>
              <p>{t("beforeGaps")}</p>
              <ul className="flex flex-col gap-1">
                {f.gaps.map((g) => (
                  <li key={g.id} className="flex flex-wrap items-center gap-2">
                    <ConclusionBadge status={g.status} />
                    <span className="break-words">{controlTitle(g, locale)}</span>
                    <span className="text-xs text-muted-foreground">{g.published ? t("gapPublished") : t("gapUnpublished")}</span>
                  </li>
                ))}
              </ul>
            </>
          ) : null}
        </div>
      ))}
    </div>
  );
}
