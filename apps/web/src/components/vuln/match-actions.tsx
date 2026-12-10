"use client";

import { useTranslations } from "next-intl";
import { ActionForm } from "./action-form";
import {
  EXCEPTION_KINDS,
  PRIORITIES,
  RETEST_METHODS,
  RETEST_RESULTS,
  type LinkedFinding,
  type VulnDocument,
} from "@/lib/vuln";

const base = (auditId: string) => `/audits/${auditId}/vulnerabilities`;
const today = () => new Date().toISOString().slice(0, 10);
const plusDays = (n: number) => new Date(Date.now() + n * 86_400_000).toISOString().slice(0, 10);

export function CorrelateAction({ auditId }: { auditId: string }) {
  const t = useTranslations("Vuln");
  return (
    <ActionForm
      path={`${base(auditId)}/correlate`}
      fields={[]}
      submitLabel={t("correlate")}
      build={() => ({})}
      testId="correlate"
      className="flex flex-col gap-2"
    />
  );
}

export function DecisionAction({ auditId, matchId, current }: { auditId: string; matchId: string; current: string }) {
  const t = useTranslations("Vuln");
  const options = (["CONFIRMED", "FALSE_POSITIVE", "REQUIRES_REVIEW"] as const)
    .filter((s) => s !== current)
    .map((s) => ({ value: s, label: t(`decision.${s}`) }));
  return (
    <ActionForm
      path={`${base(auditId)}/${matchId}/decision`}
      testId="decision-form"
      fields={[
        { name: "status", label: t("decisionLabel"), kind: "select", options },
        { name: "note", label: t("justification"), kind: "textarea", required: true, help: t("decisionHelp") },
      ]}
      submitLabel={t("saveDecision")}
    />
  );
}

export function AcknowledgeAction({ auditId, matchId }: { auditId: string; matchId: string }) {
  const t = useTranslations("Vuln");
  return (
    <ActionForm
      path={`${base(auditId)}/${matchId}/acknowledge`}
      fields={[{ name: "note", label: t("note"), kind: "textarea", required: true }]}
      submitLabel={t("acknowledge")}
      variant="outline"
    />
  );
}

export function LinkFindingAction({ auditId, matchId, suggestions }: { auditId: string; matchId: string; suggestions: LinkedFinding[] }) {
  const t = useTranslations("Vuln");
  if (suggestions.length === 0) return null;
  return (
    <ActionForm
      path={`${base(auditId)}/${matchId}/findings`}
      fields={[
        {
          name: "finding_id",
          label: t("suggestedFinding"),
          kind: "select",
          options: suggestions.map((f) => ({ value: f.id, label: `${f.title} (${f.cve ?? "—"})` })),
          help: t("suggestedFindingHelp"),
        },
        { name: "note", label: t("note"), kind: "text", maxLength: 2000 },
      ]}
      submitLabel={t("linkFinding")}
      variant="outline"
    />
  );
}

export function AssessAction({ auditId, matchId }: { auditId: string; matchId: string }) {
  const t = useTranslations("Vuln");
  return (
    <ActionForm
      path={`${base(auditId)}/${matchId}/assessments`}
      testId="assess-form"
      fields={[{ name: "note", label: t("auditorNote"), kind: "textarea", help: t("assessHelp") }]}
      submitLabel={t("saveAssessment")}
    />
  );
}

export function RemediationAction({ auditId, matchId }: { auditId: string; matchId: string }) {
  const t = useTranslations("Vuln");
  return (
    <ActionForm
      path={`${base(auditId)}/${matchId}/remediation`}
      testId="remediation-form"
      fields={[
        { name: "recommendation", label: t("recommendation"), kind: "textarea", required: true, maxLength: 8000 },
        {
          name: "priority",
          label: t("priority"),
          kind: "select",
          options: [{ value: "", label: t("prioritySuggested") }, ...PRIORITIES.map((p) => ({ value: p, label: t(`priorityLabel.${p}`) }))],
          help: t("priorityHelp"),
        },
        { name: "due_date", label: t("dueDate"), kind: "date" },
        { name: "owner_name", label: t("ownerName"), kind: "text", maxLength: 200 },
        { name: "owner_email", label: t("ownerEmail"), kind: "email" },
        { name: "justification", label: t("overrideJustification"), kind: "textarea", maxLength: 2000 },
      ]}
      submitLabel={t("requireRemediation")}
    />
  );
}

export function ProgressAction({ auditId, matchId }: { auditId: string; matchId: string }) {
  const t = useTranslations("Vuln");
  return (
    <ActionForm
      path={`${base(auditId)}/${matchId}/remediation/progress`}
      testId="progress-form"
      fields={[
        {
          name: "status",
          label: t("progressStatus"),
          kind: "select",
          options: [
            { value: "IN_PROGRESS", label: t("remediationStatus.IN_PROGRESS") },
            { value: "DECLARED_FIXED", label: t("remediationStatus.DECLARED_FIXED") },
          ],
          help: t("progressHelp"),
        },
        { name: "note", label: t("note"), kind: "textarea", required: true },
      ]}
      submitLabel={t("saveProgress")}
    />
  );
}

export function RetestAction({ auditId, matchId, documents }: { auditId: string; matchId: string; documents: VulnDocument[] }) {
  const t = useTranslations("Vuln");
  const clean = documents.filter((d) => d.scan_status === "clean");
  return (
    <ActionForm
      path={`${base(auditId)}/${matchId}/retests`}
      testId="retest-form"
      fields={[
        { name: "result", label: t("retestResult"), kind: "select", options: RETEST_RESULTS.map((r) => ({ value: r, label: t(`retestResultLabel.${r}`) })) },
        { name: "method", label: t("retestMethod"), kind: "select", options: RETEST_METHODS.map((m) => ({ value: m, label: t(`retestMethodLabel.${m}`) })) },
        {
          name: "document_id",
          label: t("retestDocument"),
          kind: "select",
          options: [{ value: "", label: t("none") }, ...clean.map((d) => ({ value: d.id, label: d.filename }))],
        },
        { name: "technical_evidence_id", label: t("technicalEvidenceId"), kind: "text", maxLength: 36, help: t("technicalEvidenceHelp") },
        { name: "note", label: t("retestNote"), kind: "textarea", required: true, help: t("retestHelp") },
      ]}
      build={(v) => ({
        result: v.result,
        method: v.method,
        note: v.note,
        technical_evidence_id: v.technical_evidence_id || null,
        document_ids: v.document_id ? [v.document_id] : [],
      })}
      submitLabel={t("saveRetest")}
    />
  );
}

export function CloseAction({ auditId, matchId }: { auditId: string; matchId: string }) {
  const t = useTranslations("Vuln");
  return (
    <ActionForm
      path={`${base(auditId)}/${matchId}/close`}
      testId="close-form"
      fields={[{ name: "note", label: t("closeNote"), kind: "textarea", required: true }]}
      submitLabel={t("close")}
    />
  );
}

export function CommentAction({ auditId, matchId }: { auditId: string; matchId: string }) {
  const t = useTranslations("Vuln");
  return (
    <ActionForm
      path={`${base(auditId)}/${matchId}/comments`}
      fields={[{ name: "note", label: t("comment"), kind: "textarea", required: true }]}
      submitLabel={t("addComment")}
      variant="outline"
    />
  );
}

export function DocumentUploadAction({ auditId, matchId }: { auditId: string; matchId: string }) {
  const t = useTranslations("Vuln");
  return (
    <ActionForm
      path={`${base(auditId)}/${matchId}/documents`}
      multipart
      testId="document-form"
      fields={[
        { name: "file", label: t("documentFile"), kind: "file", required: true, help: t("documentHelp") },
        { name: "description", label: t("documentDescription"), kind: "text", maxLength: 2000 },
      ]}
      submitLabel={t("uploadDocument")}
      variant="outline"
    />
  );
}

export function ExceptionRequestAction({ auditId, matchId }: { auditId: string; matchId: string }) {
  const t = useTranslations("Vuln");
  return (
    <ActionForm
      path={`${base(auditId)}/${matchId}/exceptions`}
      testId="exception-form"
      fields={[
        { name: "kind", label: t("exceptionKind"), kind: "select", options: EXCEPTION_KINDS.map((k) => ({ value: k, label: t(`exceptionKindLabel.${k}`) })) },
        { name: "responsible_name", label: t("responsibleName"), kind: "text", required: true, maxLength: 200 },
        { name: "responsible_email", label: t("responsibleEmail"), kind: "email" },
        { name: "review_every_days", label: t("reviewEveryDays"), kind: "number", initial: "30", help: t("reviewEveryHelp") },
        { name: "starts_on", label: t("startsOn"), kind: "date", required: true, initial: today() },
        { name: "expires_on", label: t("expiresOn"), kind: "date", required: true, initial: plusDays(90), help: t("expiresHelp") },
        { name: "reason", label: t("exceptionReason"), kind: "textarea", required: true },
        { name: "compensating_controls", label: t("compensatingControls"), kind: "textarea", help: t("compensatingHelp") },
      ]}
      build={(v) => ({
        kind: v.kind,
        reason: v.reason,
        compensating_controls: v.compensating_controls || null,
        responsible_name: v.responsible_name,
        responsible_email: v.responsible_email || null,
        starts_on: v.starts_on,
        expires_on: v.expires_on,
        review_every_days: Number.parseInt(v.review_every_days || "30", 10),
      })}
      submitLabel={t("requestException")}
      variant="outline"
    />
  );
}

export function ExceptionDecisionAction({ auditId, exceptionId }: { auditId: string; exceptionId: string }) {
  const t = useTranslations("Vuln");
  return (
    <ActionForm
      path={`${base(auditId)}/exceptions/${exceptionId}/decision`}
      testId="exception-decision"
      fields={[
        {
          name: "approve",
          label: t("exceptionDecision"),
          kind: "select",
          options: [
            { value: "true", label: t("approve") },
            { value: "false", label: t("reject") },
          ],
          help: t("fourEyesHelp"),
        },
        { name: "note", label: t("justification"), kind: "textarea", required: true },
      ]}
      build={(v) => ({ approve: v.approve === "true", note: v.note })}
      submitLabel={t("saveDecision")}
    />
  );
}

export function ExceptionRevokeAction({ auditId, exceptionId }: { auditId: string; exceptionId: string }) {
  const t = useTranslations("Vuln");
  return (
    <ActionForm
      path={`${base(auditId)}/exceptions/${exceptionId}/revoke`}
      fields={[{ name: "note", label: t("revokeNote"), kind: "textarea", required: true }]}
      submitLabel={t("revoke")}
      variant="destructive"
    />
  );
}
