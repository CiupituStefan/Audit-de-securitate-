"use client";

import { useTranslations } from "next-intl";
import { ActionForm } from "./action-form";
import { CLIENT_SOFTWARE_SOURCES, EXPOSURES, IMPACT_FIELDS, IMPACT_LEVELS, MANUAL_SOFTWARE_SOURCES, type BusinessContext } from "@/lib/vuln";

const base = (orgId: string, assetId: string) => `/organizations/${orgId}/assets/${assetId}`;

export function BusinessContextAction({ orgId, assetId, current }: { orgId: string; assetId: string; current: BusinessContext }) {
  const t = useTranslations("Vuln");
  const level = IMPACT_LEVELS.map((l) => ({ value: l, label: t(`impact.${l}`) }));
  return (
    <ActionForm
      path={`${base(orgId, assetId)}/business-context`}
      method="PUT"
      testId="context-form"
      fields={[
        { name: "exposure", label: t("exposureLabel"), kind: "select", initial: current.exposure, options: EXPOSURES.map((e) => ({ value: e, label: t(`exposure.${e}`) })) },
        ...IMPACT_FIELDS.map((f) => ({ name: f, label: t(`impactField.${f}`), kind: "select" as const, initial: current[f], options: level })),
        { name: "business_context_note", label: t("contextNote"), kind: "textarea", initial: current.business_context_note ?? "" },
        { name: "justification", label: t("changeJustification"), kind: "textarea", maxLength: 2000, help: t("changeJustificationHelp") },
      ]}
      submitLabel={t("saveContext")}
    />
  );
}

export function SoftwareCreateAction({ orgId, assetId, clientSide, canVerify }: { orgId: string; assetId: string; clientSide: boolean; canVerify: boolean }) {
  const t = useTranslations("Vuln");
  const sources = clientSide ? CLIENT_SOFTWARE_SOURCES : MANUAL_SOFTWARE_SOURCES.filter((s) => s !== "client_declared" && (s !== "auditor_verified" || canVerify));
  return (
    <ActionForm
      path={`${base(orgId, assetId)}/software`}
      testId="software-form"
      fields={[
        { name: "vendor", label: t("vendor"), kind: "text", maxLength: 200 },
        { name: "product", label: t("product"), kind: "text", required: true, maxLength: 200 },
        { name: "version", label: t("version"), kind: "text", maxLength: 100, help: t("versionHelp") },
        { name: "cpe", label: t("cpe"), kind: "text", maxLength: 500, placeholder: "cpe:2.3:a:vendor:product:version:*:*:*:*:*:*:*", help: t("cpeHelp") },
        { name: "source", label: t("versionSource"), kind: "select", options: sources.map((s) => ({ value: s, label: t(`source.${s}`) })) },
        { name: "evidence_note", label: t("evidenceNote"), kind: "textarea", maxLength: 2000, help: t("evidenceNoteHelp") },
      ]}
      submitLabel={t("addSoftware")}
    />
  );
}

export function SoftwareVerifyAction({ orgId, assetId, softwareId }: { orgId: string; assetId: string; softwareId: string }) {
  const t = useTranslations("Vuln");
  return (
    <ActionForm
      path={`${base(orgId, assetId)}/software/${softwareId}/verification`}
      testId="verify-form"
      fields={[
        { name: "cpe_verified", label: t("cpeVerified"), kind: "checkbox" },
        { name: "version_verified", label: t("versionVerified"), kind: "checkbox" },
        { name: "method", label: t("verificationMethod"), kind: "textarea", required: true, help: t("verificationMethodHelp") },
      ]}
      build={(v) => ({ cpe_verified: v.cpe_verified === "true", version_verified: v.version_verified === "true", method: v.method })}
      submitLabel={t("recordVerification")}
      variant="outline"
    />
  );
}

export function SoftwareUpdateAction({ orgId, assetId, softwareId, version }: { orgId: string; assetId: string; softwareId: string; version: string | null }) {
  const t = useTranslations("Vuln");
  return (
    <ActionForm
      path={`${base(orgId, assetId)}/software/${softwareId}`}
      method="PATCH"
      fields={[
        { name: "version", label: t("version"), kind: "text", maxLength: 100, initial: version ?? "" },
        { name: "justification", label: t("changeJustification"), kind: "textarea", required: true, help: t("versionChangeHelp") },
      ]}
      build={(v) => ({ version: v.version || null, justification: v.justification })}
      submitLabel={t("updateVersion")}
      variant="outline"
    />
  );
}

export function SoftwareRetireAction({ orgId, assetId, softwareId }: { orgId: string; assetId: string; softwareId: string }) {
  const t = useTranslations("Vuln");
  return (
    <ActionForm
      path={`${base(orgId, assetId)}/software/${softwareId}/retire`}
      fields={[{ name: "note", label: t("retireNote"), kind: "textarea", required: true }]}
      submitLabel={t("retire")}
      variant="destructive"
    />
  );
}
