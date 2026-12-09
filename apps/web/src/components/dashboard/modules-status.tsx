import { getTranslations } from "next-intl/server";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { PLATFORM_MODULES } from "@/lib/modules";

const VARIANT = { operational: "success", foundation: "info", planned: "neutral" } as const;

export async function ModulesStatus() {
  const t = await getTranslations("Dashboard");
  const tm = await getTranslations("Modules");
  return (
    <Card>
      <CardHeader>
        <CardTitle>{t("modulesTitle")}</CardTitle>
        <CardDescription>{t("modulesSubtitle")}</CardDescription>
      </CardHeader>
      <CardContent>
        <ul className="grid gap-x-8 md:grid-cols-2 xl:grid-cols-3">
          {PLATFORM_MODULES.map((m) => (
            <li key={m.key} className="flex min-w-0 items-center justify-between gap-3 border-b py-2.5 text-sm">
              <span>{tm(m.key as Parameters<typeof tm>[0])}</span>
              <Badge variant={VARIANT[m.status]}>{t(`moduleStatus.${m.status}`)}</Badge>
            </li>
          ))}
        </ul>
      </CardContent>
    </Card>
  );
}
