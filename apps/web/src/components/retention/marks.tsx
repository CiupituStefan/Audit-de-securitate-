import { useFormatter, useTranslations } from "next-intl";
import { Archive, Lock } from "lucide-react";
import type { LegalHoldFlag } from "@/lib/types";
import { splitMonths } from "@/lib/retention";
import { Badge } from "@/components/ui/badge";

/** "Content deleted on <date>": replaces the download link of a disposed file. */
export function DisposedMark({ at }: { at: string }) {
  const t = useTranslations("Retention");
  const format = useFormatter();
  return (
    <span className="inline-flex items-center gap-1 text-xs text-muted-foreground" data-testid="disposed" title={t("disposedHelp")}>
      <Archive className="size-3" aria-hidden /> {t("disposedOn", { date: format.dateTime(new Date(at), { dateStyle: "medium" }) })}
    </span>
  );
}

/** That deletion is blocked, for both sides; the reason stays on the provider's page. */
export function HoldBadges({ holds }: { holds: LegalHoldFlag[] | undefined }) {
  const t = useTranslations("Retention");
  const format = useFormatter();
  return (holds ?? []).map((h) => (
    <Badge key={h.label} variant="danger" data-testid="legal-hold" title={t("holdSince", { date: format.dateTime(new Date(h.since), { dateStyle: "medium" }) })}>
      <Lock className="mr-1 size-3" aria-hidden /> {t("holdBadge", { label: h.label })}
    </Badge>
  ));
}

export function PeriodText({ months }: { months: number }) {
  const t = useTranslations("Retention");
  const p = splitMonths(months);
  return <>{[p.years ? t("years", { n: p.years }) : null, p.months || !p.years ? t("months", { n: p.months }) : null].filter(Boolean).join(" ")}</>;
}
