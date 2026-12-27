import { useTranslations } from "next-intl";
import type { SsoOrganization } from "@/lib/types";
import { Alert } from "@/components/ui/alert";

/** The person's organisations that a password session does not open. */
export function SsoRequiredNotice({ organizations }: { organizations: SsoOrganization[] }) {
  const t = useTranslations("Shell");
  if (organizations.length === 0) return null;
  return (
    <Alert variant="warning" className="mx-auto mb-6 max-w-6xl" data-testid="sso-required">
      {t("ssoRequired", { names: organizations.map((o) => o.organization_name).join(", ") })}
    </Alert>
  );
}
