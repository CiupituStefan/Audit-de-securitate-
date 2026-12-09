import { useTranslations } from "next-intl";
import { Badge } from "@/components/ui/badge";
import { AUDIT_STATUS_VARIANT, AUTHORIZATION_STATUS_VARIANT, SCOPE_STATUS_VARIANT } from "@/lib/audits";
import type { AuditStatus, AuthorizationEffectiveStatus, ScopeStatus } from "@/lib/types";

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
