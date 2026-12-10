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

/** Platform administrators only: offline import of one FIRST EPSS CSV file (.csv or .csv.gz, max 32 MiB). */
export function EpssImportAction() {
  const t = useTranslations("Vuln");
  return (
    <ActionForm
      path="/admin/vulnerability-feeds/epss/import"
      multipart
      testId="epss-import"
      fields={[{ name: "file", label: t("epssFile"), kind: "file", required: true, help: t("epssFileHelp") }]}
      submitLabel={t("epssImportSubmit")}
    />
  );
}
