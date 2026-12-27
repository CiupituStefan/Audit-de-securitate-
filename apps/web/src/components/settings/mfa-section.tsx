"use client";

import { useTranslations } from "next-intl";
import { useState } from "react";
import { MfaFlow } from "@/components/auth/mfa-flow";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";

export function MfaSection({ enabled, hasPassword = true }: { enabled: boolean; hasPassword?: boolean }) {
  const t = useTranslations("Settings");
  const [enrolling, setEnrolling] = useState(false);
  const [replacing, setReplacing] = useState(false);
  const [password, setPassword] = useState("");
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
      {enabled && !hasPassword ? <p className="text-sm text-muted-foreground">{t("replaceNeedsPassword")}</p> : null}
      {enabled && hasPassword && !replacing ? (
        <form
          method="post"
          className="flex flex-col gap-3"
          onSubmit={(e) => {
            e.preventDefault();
            if (password) setReplacing(true);
          }}
        >
          <p className="text-sm text-muted-foreground">{t("replaceMfaHelp")}</p>
          <Field id="mfa-replace-password" label={t("currentPassword")}>
            <Input type="password" autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} />
          </Field>
          <div>
            <Button type="submit" variant="outline" disabled={!password}>
              {t("replaceMfa")}
            </Button>
          </div>
        </form>
      ) : null}
      {enabled && replacing ? <MfaFlow status="mfa_enrollment_required" embedded replacePassword={password} /> : null}
    </div>
  );
}
