"use client";

import { useFormatter, useLocale, useTranslations } from "next-intl";
import { CONCLUSION_VARIANT, type ControlList, type Source } from "@/lib/compliance";
import type { ComplianceStatus } from "@/lib/reports";
import { tx } from "@/lib/technical";
import { Badge } from "@/components/ui/badge";

export function ConclusionBadge({ status }: { status: ComplianceStatus }) {
  const t = useTranslations("Reports.compliance");
  return (
    <Badge variant={CONCLUSION_VARIANT[status]} data-testid="conclusion" data-status={status}>
      {t(status)}
    </Badge>
  );
}

/** Whose list it is, its version and how far it was checked: said wherever a list is used. */
export function ListLine({ list }: { list: ControlList }) {
  const t = useTranslations("Compliance");
  const locale = useLocale() as "ro" | "en";
  const note = list.completeness_note?.[locale] ?? list.completeness_note?.en;
  return (
    <div className="flex flex-col gap-1 text-xs text-muted-foreground" data-testid="list-line">
      <span className="break-words">
        {list.name} · {list.version} · {t(`owners.${list.owner}`)} · {tx(t, `reviews.${list.reviewed}`, list.reviewed)} · {tx(t, `completeness.${list.completeness}`, list.completeness)}
      </span>
      <span className="break-words">
        {t("source")}: {list.source}
        {list.licence ? <> · {t("licence")}: {list.licence}</> : null}
      </span>
      {note ? <span className="break-words">{note}</span> : null}
    </div>
  );
}

export function SourceList({ sources }: { sources: Source[] }) {
  const t = useTranslations("Compliance");
  const format = useFormatter();
  return (
    <ul className="flex flex-col gap-1" data-testid="sources">
      {sources.map((s, i) => (
        <li key={s.id ?? i} className="break-words">
          <Badge>{t(`kinds.${s.kind}`)}</Badge>{" "}
          {s.kind === "observation" ? (
            <>
              {s.method ? t(`methods.${s.method}`) : null} · {s.on ? format.dateTime(new Date(s.on), { dateStyle: "medium", timeZone: "UTC" }) : "—"} · {s.who} — <span className="whitespace-pre-wrap">{s.text}</span>
            </>
          ) : (
            s.label
          )}{" "}
          {s.problem ? <Badge variant="danger">{t(`problems.${s.problem}`)}</Badge> : null}
        </li>
      ))}
    </ul>
  );
}
