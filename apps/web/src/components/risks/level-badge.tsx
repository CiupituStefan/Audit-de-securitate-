"use client";

import { useTranslations } from "next-intl";
import { LEVEL_CLASS, type RiskLevel } from "@/lib/risk";

export function LevelBadge({ level }: { level: RiskLevel | null | undefined }) {
  const t = useTranslations("Risks");
  if (!level) return <span className="text-xs text-muted-foreground">{t("notRated")}</span>;
  return (
    <span className={`inline-flex rounded px-1.5 py-0.5 text-xs font-medium ${LEVEL_CLASS[level]}`} data-level={level}>
      {t(`levels.${level}`)}
    </span>
  );
}
