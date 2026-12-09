"use client";

import { useTranslations } from "next-intl";
import { useState } from "react";
import { MfaFlow } from "@/components/auth/mfa-flow";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";

export function MfaSection({ enabled }: { enabled: boolean }) {
  const t = useTranslations("Settings");
  const [enrolling, setEnrolling] = useState(false);
  return (
    <div className="flex max-w-md flex-col gap-4">
      <div className="flex items-center justify-between gap-4">
        <span className="text-sm font-medium">{t("mfaStatus")}</span>
        <Badge variant={enabled ? "success" : "warning"} data-testid="mfa-status">
          {enabled ? t("enabled") : t("disabled")}
        </Badge>
      </div>
      {!enabled && !enrolling ? (
        <div>
          <Button variant="outline" onClick={() => setEnrolling(true)}>
            {t("enableMfa")}
          </Button>
        </div>
      ) : null}
      {!enabled && enrolling ? <MfaFlow status="mfa_enrollment_required" embedded /> : null}
    </div>
  );
}
