"use client";

import { useTranslations } from "next-intl";
import { useState } from "react";
import { Badge } from "@/components/ui/badge";
import { ActionForm, type FieldSpec } from "@/components/vuln/action-form";
import {
  ITEM_DECISIONS,
  REPORT_KINDS,
  reportBase,
  type ReviewItem,
  type VersionStatus,
} from "@/lib/reports";

type Variant = "neutral" | "info" | "success" | "warning" | "danger";

const STATUS_VARIANT: Record<VersionStatus, Variant> = {
  DRAFT: "neutral",
  AUDITOR_REVIEW: "info",
  REVIEWER_APPROVAL: "info",
  APPROVED: "success",
  SIGNATURE_PENDING: "warning",
  SIGNED: "success",
  SIGNATURE_FAILED: "danger",
  PUBLISHED: "success",
  SUPERSEDED: "neutral",
  INVALIDATED: "warning",
};

export function VersionStatusBadge({ status }: { status: VersionStatus }) {
  const t = useTranslations("Reports.status");
  return (
    <Badge variant={STATUS_VARIANT[status]} data-testid="version-status" data-status={status}>
      {t(status)}
    </Badge>
  );
}

export function CreateReportForm({ auditId }: { auditId: string }) {
  const t = useTranslations("Reports");
  return (
    <ActionForm
      testId="create-report"
      path={reportBase(auditId)}
      submitLabel={t("create")}
      fields={[
        {
          name: "kind",
          label: t("kindLabel"),
          kind: "select",
          options: REPORT_KINDS.map((k) => ({ value: k, label: t(`kind.${k}`) })),
        },
      ]}
    />
  );
}

export function GenerateVersionForm({
  auditId,
  reportId,
  sections,
  mandatory,
  needsReason,
}: {
  auditId: string;
  reportId: string;
  sections: string[];
  mandatory: string[];
  needsReason: boolean;
}) {
  const t = useTranslations("Reports");
  const optional = sections.filter((s) => !mandatory.includes(s));
  const fields: FieldSpec[] = [
    {
      name: "language",
      label: t("language"),
      kind: "select",
      options: [
        { value: "ro", label: "Română" },
        { value: "en", label: "English" },
      ],
    },
    ...optional.map((s) => ({ name: `sec_${s}`, label: t(`section.${s}` as Parameters<typeof t>[0]), kind: "checkbox" as const, initial: "true" })),
    {
      name: "reason",
      label: needsReason ? t("correctionReason") : t("reason"),
      kind: "textarea",
      required: needsReason,
      maxLength: 2000,
      help: needsReason ? t("correctionHelp") : t("reasonHelp"),
    },
  ];
  return (
    <ActionForm
      testId="generate-version"
      path={`${reportBase(auditId)}/${reportId}/versions`}
      submitLabel={t("generate")}
      fields={fields}
      build={(v) => ({
        language: v.language,
        sections: [...mandatory, ...optional.filter((s) => v[`sec_${s}`] === "true")],
        reason: v.reason || null,
      })}
    />
  );
}

export function EditTextForm({
  path,
  values,
}: {
  path: string;
  values: Record<"executive_summary" | "auditor_conclusion" | "recommendations" | "limitations_note", string | null>;
}) {
  const t = useTranslations("Reports");
  const keys = ["executive_summary", "auditor_conclusion", "recommendations", "limitations_note"] as const;
  return (
    <ActionForm
      testId="edit-text"
      method="PATCH"
      path={path}
      submitLabel={t("saveText")}
      fields={keys.map((k) => ({ name: k, label: t(`text.${k}`), kind: "textarea", initial: values[k] ?? "", maxLength: 20000 }))}
      build={(v) => Object.fromEntries(keys.map((k) => [k, v[k] || null]))}
    />
  );
}

export function TransitionForm({
  path,
  action,
  noteRequired = false,
  variant = "default",
}: {
  path: string;
  action: "submit" | "complete_review" | "return" | "approve" | "publish";
  noteRequired?: boolean;
  variant?: "default" | "outline" | "destructive";
}) {
  const t = useTranslations("Reports");
  const withNote = action === "return" || action === "approve" || action === "complete_review";
  const [idemKey] = useState(() => `approve-${crypto.randomUUID()}`);
  return (
    <ActionForm
      testId={`action-${action}`}
      path={`${path}/transition`}
      submitLabel={t(`action.${action}`)}
      variant={variant}
      fields={withNote ? [{ name: "note", label: noteRequired ? t("noteRequired") : t("note"), kind: "textarea", required: noteRequired }] : []}
      // A retried approval (double click, network retry) is the same request: one job.
      build={(v) => ({ action, note: v.note || null, ...(action === "approve" ? { idempotency_key: idemKey } : {}) })}
    />
  );
}

export function SignForm({ path, documentSha256 }: { path: string; documentSha256: string }) {
  const t = useTranslations("Reports");
  // The requester confirms the exact approved document: its hash is sent with the
  // request and the API refuses it if it is not the approved PDF's.
  return (
    <ActionForm
      testId="action-sign"
      path={`${path}/signature`}
      submitLabel={t("action.sign")}
      fields={[{ name: "confirm", label: t("confirmDocument", { sha: documentSha256 }), kind: "checkbox", required: true }]}
      build={() => ({ document_sha256: documentSha256 })}
    />
  );
}

export function DecisionForm({ path, item }: { path: string; item: ReviewItem }) {
  const t = useTranslations("Reports");
  // CONFIRM is offered only for items already confirmed in their own workflow; the API
  // refuses it for anything else (DETECTED never becomes CONFIRMED here).
  const choices = ITEM_DECISIONS.filter((d) => d !== "CONFIRM" || item.category === "confirmed");
  return (
    <ActionForm
      testId={`decide-${item.id}`}
      path={`${path}/decisions`}
      submitLabel={t("recordDecision")}
      fields={[
        { name: "decision", label: t("decisionLabel"), kind: "select", options: choices.map((d) => ({ value: d, label: t(`decision.${d}`) })) },
        { name: "justification", label: t("justification"), kind: "textarea", required: true, maxLength: 4000 },
      ]}
      build={(v) => ({ item_type: item.item_type, item_id: item.id, decision: v.decision, justification: v.justification })}
    />
  );
}
