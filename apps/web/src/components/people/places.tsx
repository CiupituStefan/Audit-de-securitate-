"use client";

import { useTranslations } from "next-intl";
import { OUTCOMES, type Place, type Standing } from "@/lib/people";
import { Badge } from "@/components/ui/badge";

const VARIANT = { deleted: "success", replaced: "info", kept: "warning" } as const;

/** Where a person appears and what a removal does there. What stays is named, not left out. */
export function PlacesList({ places }: { places: Place[] }) {
  const t = useTranslations("People");
  return (
    <div className="flex flex-col gap-6" data-testid="places">
      {OUTCOMES.map((outcome) => {
        const here = places.filter((p) => p.outcome === outcome);
        return here.length === 0 ? null : (
          <section key={outcome} aria-labelledby={`places-${outcome}`} className="flex flex-col gap-2">
            <h3 id={`places-${outcome}`} className="flex flex-wrap items-center gap-2 text-sm font-semibold">
              <Badge variant={VARIANT[outcome]}>{t(`outcomes.${outcome}`)}</Badge>
              <span className="font-normal text-muted-foreground">{t(`outcomeHelp.${outcome}`)}</span>
            </h3>
            <ul className="flex flex-col divide-y rounded-md border">
              {here.map((p) => (
                <li key={`${p.category}-${p.area}`} data-place={p.area ?? p.category} className="grid grid-cols-[1fr_auto] gap-x-4 px-3 py-2 text-sm">
                  <span className="font-medium">{p.area ? t("recordsIn", { area: t(`areas.${p.area}`) }) : t(`categories.${p.category}`)}</span>
                  <span className="text-right tabular-nums text-muted-foreground">{p.count === null ? t("notCounted") : t("places", { count: p.count })}</span>
                  <span className="col-span-2 text-xs text-muted-foreground">{t(`why.${p.category}`)}</span>
                </li>
              ))}
            </ul>
          </section>
        );
      })}
    </div>
  );
}

/** What has to end before somebody can be removed. */
export function StandingList({ standing }: { standing: Standing[] }) {
  const t = useTranslations("People");
  if (standing.length === 0) return <p className="text-sm">{t("nothingStanding")}</p>;
  return (
    <div className="flex flex-col gap-1 text-sm" data-testid="standing">
      <p className="font-medium">{t("standingTitle")}</p>
      <ul className="list-inside list-disc">
        {standing.map((s) => (
          <li key={`${s.blocker}-${s.organization?.id}`} data-blocker={s.blocker}>
            {t(`blockers.${s.blocker}`, { count: s.count, organization: s.organization?.name ?? "—" })}
          </li>
        ))}
      </ul>
    </div>
  );
}
