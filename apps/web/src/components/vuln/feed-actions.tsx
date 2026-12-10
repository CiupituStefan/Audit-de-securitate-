"use client";

import { useTranslations } from "next-intl";
import { ActionForm } from "./action-form";

/** Platform administrators only (the API refuses everyone else): queue one feed sync. */
export function ManualSyncAction() {
  const t = useTranslations("Vuln");
  return (
    <ActionForm
      path="/admin/vulnerability-feeds/sync"
      testId="manual-sync"
      fields={[
        {
          name: "source",
          label: t("feedSource"),
          kind: "select",
          options: (["nvd", "cisa_kev", "first_epss"] as const).map((s) => ({ value: s, label: t(`feed.${s}`) })),
        },
        { name: "cve_id", label: t("syncCve"), kind: "text", maxLength: 20, placeholder: "CVE-2021-44228", help: t("syncCveHelp") },
      ]}
      build={(v) => (v.source === "nvd" && v.cve_id ? { source: v.source, mode: "cve", cve_id: v.cve_id } : { source: v.source })}
      submitLabel={t("queueSync")}
      variant="outline"
    />
  );
}
