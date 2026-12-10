import { getTranslations } from "next-intl/server";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { PLATFORM_MODULES, effectiveStatus } from "@/lib/modules";
import { serverApiJson } from "@/lib/server-api";

const VARIANT = { available: "success", limited: "info", planned: "neutral", disabled: "warning" } as const;

export async function ModulesStatus({ locale }: { locale: string }) {
  const t = await getTranslations("Dashboard");
  const tm = await getTranslations("Modules");
  // The technical engine flag is a server setting; a profile list that cannot be read is
  // treated as "engine off" so the catalogue never overstates what is usable.
  const profiles = await serverApiJson<{ enabled: boolean }[]>("/technical/profiles", locale);
  const flags = { technicalEngine: !!profiles?.some((p) => p.enabled) };
  return (
    <Card>
      <CardHeader>
        <CardTitle>{t("modulesTitle")}</CardTitle>
        <CardDescription>{t("modulesSubtitle")}</CardDescription>
      </CardHeader>
      <CardContent>
        <ul className="grid gap-x-8 md:grid-cols-2 xl:grid-cols-3">
          {PLATFORM_MODULES.map((m) => {
            const status = effectiveStatus(m.key, m.status, flags);
            return (
              <li key={m.key} className="flex min-w-0 items-center justify-between gap-3 border-b py-2.5 text-sm">
                <span>{tm(m.key as Parameters<typeof tm>[0])}</span>
                <Badge variant={VARIANT[status]} data-module={m.key} data-status={status}>
                  {t(`moduleStatus.${status}`)}
                </Badge>
              </li>
            );
          })}
        </ul>
        <p className="mt-3 text-xs text-muted-foreground">{t("moduleStatusLegend")}</p>
      </CardContent>
    </Card>
  );
}
