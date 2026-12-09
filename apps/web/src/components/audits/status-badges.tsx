import { useTranslations } from "next-intl";
import { Badge } from "@/components/ui/badge";
import { AUDIT_STATUS_VARIANT, AUTHORIZATION_STATUS_VARIANT, SCOPE_STATUS_VARIANT } from "@/lib/audits";
import type { AuditStatus, AuthorizationEffectiveStatus, DocumentScanStatus, ScopeStatus } from "@/lib/types";

export function AuditStatusBadge({ status }: { status: AuditStatus }) {
  const t = useTranslations("AuditStatus");
  return (
    <Badge variant={AUDIT_STATUS_VARIANT[status]} data-testid="audit-status">
      {t(status)}
    </Badge>
  );
}

export function ScopeStatusBadge({ status }: { status: ScopeStatus }) {
  const t = useTranslations("ScopeStatus");
  return <Badge variant={SCOPE_STATUS_VARIANT[status]}>{t(status)}</Badge>;
}

export function AuthorizationStatusBadge({ status }: { status: AuthorizationEffectiveStatus }) {
  const t = useTranslations("AuthorizationStatus");
  return (
    <Badge variant={AUTHORIZATION_STATUS_VARIANT[status]} data-testid="authorization-status">
      {t(status)}
    </Badge>
  );
}

const SCAN_VARIANT = { pending: "warning", clean: "success", infected: "danger", error: "warning" } as const;

/** Antivirus result of an uploaded document (Sprint 03). */
export function ScanStatusBadge({ status }: { status: DocumentScanStatus }) {
  const t = useTranslations("Scan");
  return (
    <Badge variant={SCAN_VARIANT[status]} data-testid="scan-status">
      {t(status)}
    </Badge>
  );
}
