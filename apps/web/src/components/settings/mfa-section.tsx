"use client";

import { useLocale, useTranslations } from "next-intl";
import { useState } from "react";
import { apiFetch } from "@/lib/api";
import { type Enrollment, enrollment, MfaFlow } from "@/components/auth/mfa-flow";
import { ConfirmForm } from "@/components/people/identity";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";

export function MfaSection({ enabled, hasPassword = true, recovered = false }: { enabled: boolean; hasPassword?: boolean; recovered?: boolean }) {
  const t = useTranslations("Settings");
  const locale = useLocale();
  const [enrolling, setEnrolling] = useState(false);
  const [asking, setAsking] = useState(false);
  const [started, setStarted] = useState<Enrollment | null>(null);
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
      {enabled && !started ? (
        <>
          <p className="text-sm text-muted-foreground">{t("replaceMfaHelp")}</p>
          {asking ? (
            <ConfirmForm
              id="mfa-replace"
              hasPassword={hasPassword}
              recovered={recovered}
              submit={t("replaceMfa")}
              onCancel={() => setAsking(false)}
              onConfirm={async ({ password, code, key }) =>
                setStarted(await enrollment(await apiFetch("/auth/mfa/replace", { method: "POST", locale, body: { current_password: password, code, key } })))
              }
            />
          ) : (
            <div>
              <Button variant="outline" onClick={() => setAsking(true)}>
                {t("replaceMfa")}…
              </Button>
            </div>
          )}
        </>
      ) : null}
      {enabled && started ? <MfaFlow status="mfa_enrollment_required" embedded started={started} /> : null}
    </div>
  );
}
