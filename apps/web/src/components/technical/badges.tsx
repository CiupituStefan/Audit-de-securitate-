import { useTranslations } from "next-intl";
import { Badge } from "@/components/ui/badge";
import type { CheckOutcome, EvidenceValidation, FindingStatus, Severity, TaskStatus } from "@/lib/technical";

type Variant = "neutral" | "info" | "success" | "warning" | "danger";

const TASK: Record<TaskStatus, Variant> = {
  QUEUED: "neutral",
  CLAIMED: "info",
  RUNNING: "info",
  COMPLETED: "success",
  PARTIAL: "warning",
  FAILED: "danger",
  BLOCKED: "danger",
  STOPPED: "warning",
  EXPIRED: "neutral",
};

export function TaskStatusBadge({ status }: { status: TaskStatus }) {
  const t = useTranslations("Technical.taskStatus");
  return (
    <Badge variant={TASK[status]} data-testid="task-status">
      {t(status)}
    </Badge>
  );
}

const OUTCOME: Record<CheckOutcome, Variant> = { success: "success", failed: "danger", incomplete: "warning", unavailable: "warning", unknown: "neutral" };

export function OutcomeBadge({ outcome }: { outcome: CheckOutcome }) {
  const t = useTranslations("Technical.outcome");
  return <Badge variant={OUTCOME[outcome]}>{t(outcome)}</Badge>;
}

const VALIDATION: Record<EvidenceValidation, Variant> = { received: "neutral", reviewed: "success", rejected: "danger" };

export function ValidationBadge({ validation }: { validation: EvidenceValidation }) {
  const t = useTranslations("Technical.validation");
  return <Badge variant={VALIDATION[validation]}>{t(validation)}</Badge>;
}

const FINDING: Record<FindingStatus, Variant> = {
  DETECTED: "neutral",
  NEEDS_REVIEW: "info",
  CONFIRMED: "danger",
  REJECTED: "neutral",
  REMEDIATION_IN_PROGRESS: "warning",
  RESOLVED: "success",
  REOPENED: "danger",
};

export function FindingStatusBadge({ status }: { status: FindingStatus }) {
  const t = useTranslations("Technical.findingStatus");
  return (
    <Badge variant={FINDING[status]} data-testid="finding-status">
      {t(status)}
    </Badge>
  );
}

const SEVERITY: Record<Severity, Variant> = { info: "neutral", low: "info", medium: "warning", high: "danger", critical: "danger" };

export function SeverityBadge({ severity }: { severity: Severity }) {
  const t = useTranslations("Technical.severity");
  return <Badge variant={SEVERITY[severity]}>{t(severity)}</Badge>;
}

export function OnlineBadge({ online, revoked }: { online: boolean; revoked: boolean }) {
  const t = useTranslations("Technical");
  if (revoked) return <Badge variant="danger">{t("agentStatus.revoked")}</Badge>;
  return <Badge variant={online ? "success" : "neutral"}>{online ? t("online") : t("offline")}</Badge>;
}
