"use client";

import { useLocale, useTranslations } from "next-intl";
import { useEffect, useState } from "react";
import { Badge } from "@/components/ui/badge";
import { Alert } from "@/components/ui/alert";
import { ActionForm, type FieldSpec } from "@/components/vuln/action-form";
import {
  COMPLIANCE_STATUSES,
  ITEM_DECISIONS,
  REPORT_KINDS,
  reportBase,
  type CatalogFramework,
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
  return (
    <ActionForm
      testId={`action-${action}`}
      path={`${path}/transition`}
      submitLabel={t(`action.${action}`)}
      variant={variant}
      fields={withNote ? [{ name: "note", label: noteRequired ? t("noteRequired") : t("note"), kind: "textarea", required: noteRequired }] : []}
      build={(v) => ({ action, note: v.note || null })}
    />
  );
}

export function SignForm({ path }: { path: string }) {
  const t = useTranslations("Reports");
  return <ActionForm testId="action-sign" path={`${path}/signature`} submitLabel={t("action.sign")} fields={[]} build={() => ({})} />;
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

/** Draft/final HTML shown in a fully sandboxed frame (no scripts, no same-origin). */
export function ReportPreview({ path }: { path: string }) {
  const t = useTranslations("Reports");
  const locale = useLocale();
  const [html, setHtml] = useState<string | null>(null);
  const [error, setError] = useState(false);
  useEffect(() => {
    let cancelled = false;
    fetch(`/api/v1${path}/render?format=html`, { credentials: "same-origin", cache: "no-store", headers: { "Accept-Language": locale } })
      .then(async (r) => {
        if (!r.ok) throw new Error(String(r.status));
        const text = await r.text();
        if (!cancelled) setHtml(text);
      })
      .catch(() => !cancelled && setError(true));
    return () => {
      cancelled = true;
    };
  }, [path, locale]);
  if (error) return <Alert variant="error">{t("previewError")}</Alert>;
  if (html === null) return <p className="text-sm text-muted-foreground">{t("previewLoading")}</p>;
  return <iframe title={t("preview")} sandbox="" srcDoc={html} className="h-[70vh] w-full rounded-md border bg-white" data-testid="report-preview" />;
}

export function AssessmentForm({ auditId, frameworks, locale }: { auditId: string; frameworks: CatalogFramework[]; locale: "ro" | "en" }) {
  const t = useTranslations("Reports");
  const [fw, setFw] = useState(frameworks[0]?.key ?? "");
  const current = frameworks.find((f) => f.key === fw);
  const title = (c: CatalogFramework["controls"][number]) =>
    c.title && typeof c.title === "object" ? `${c.id} — ${c.title[locale]}` : c.id;
  return (
    <div className="flex flex-col gap-3">
      <label className="flex flex-col gap-1 text-sm font-medium">
        {t("framework")}
        <select className="h-9 rounded-md border bg-background px-2 text-sm" value={fw} onChange={(e) => setFw(e.target.value)} data-testid="framework-select">
          {frameworks.map((f) => (
            <option key={f.key} value={f.key}>
              {f.name} ({f.version})
            </option>
          ))}
        </select>
      </label>
      {current ? (
        <ActionForm
          key={current.key}
          testId="assess-control"
          path={`/audits/${auditId}/compliance/assessments`}
          submitLabel={t("assess")}
          fields={[
            { name: "control_id", label: t("controlField"), kind: "select", options: current.controls.map((c) => ({ value: c.id, label: title(c) })) },
            { name: "status", label: t("complianceStatusLabel"), kind: "select", options: COMPLIANCE_STATUSES.map((s) => ({ value: s, label: t(`compliance.${s}`) })) },
            { name: "justification", label: t("justification"), kind: "textarea", required: true, maxLength: 4000 },
            { name: "recommendation", label: t("recommendation"), kind: "textarea", maxLength: 4000 },
            { name: "finding_ids", label: t("findingRefs"), help: t("findingRefsHelp") },
          ]}
          build={(v) => ({
            framework: current.key,
            control_id: v.control_id,
            status: v.status,
            applicable: v.status !== "NOT_APPLICABLE",
            justification: v.justification,
            recommendation: v.recommendation || null,
            finding_refs: (v.finding_ids || "")
              .split(/[\s,]+/)
              .filter(Boolean)
              .map((id) => ({ type: "finding", id })),
          })}
        />
      ) : null}
    </div>
  );
}
