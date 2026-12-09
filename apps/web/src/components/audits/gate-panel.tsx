import { getTranslations } from "next-intl/server";
import { CheckCircle2, Lock, ShieldCheck, XCircle } from "lucide-react";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import type { GateResult } from "@/lib/types";

/** Read-only view of the backend authorization gate. No scanner is triggered from here. */
export async function GatePanel({ gate }: { gate: GateResult | null }) {
  const t = await getTranslations("Gate");
  // Unknown codes (newer API) fall back to the raw code instead of crashing.
  const checkLabel = (code: string) => (t.has(`checks.${code}` as "checks.audit_status") ? t(`checks.${code}` as "checks.audit_status") : code);
  return (
    <Card data-testid="gate-panel">
      <CardHeader>
        <div className="flex flex-wrap items-center justify-between gap-2">
          <CardTitle>{t("title")}</CardTitle>
          {gate ? (
            gate.allowed ? (
              <Badge variant="success">
                <ShieldCheck aria-hidden className="size-3" />
                {t("allowed")}
              </Badge>
            ) : (
              <Badge variant="danger" data-testid="gate-blocked">
                <Lock aria-hidden className="size-3" />
                {t("blocked")}
              </Badge>
            )
          ) : null}
        </div>
        <CardDescription>{t("noScanners")}</CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-4">
        {!gate ? (
          <Alert variant="error">{t("loadError")}</Alert>
        ) : (
          <>
            <ul className="flex flex-col gap-2 text-sm">
              {gate.checks.map((c) => (
                <li key={c.code} className="flex items-start gap-2">
                  {c.passed ? (
                    <CheckCircle2 aria-hidden className="mt-0.5 size-4 shrink-0 text-success" />
                  ) : (
                    <XCircle aria-hidden className="mt-0.5 size-4 shrink-0 text-destructive" />
                  )}
                  <span className={c.passed ? "" : "text-muted-foreground"}>{checkLabel(c.code)}</span>
                </li>
              ))}
            </ul>
            {gate.assets.length > 0 ? (
              <div className="flex flex-col gap-2">
                <p className="text-sm font-medium">{t("assetsTitle")}</p>
                <ul className="divide-y rounded-md border text-sm">
                  {gate.assets.map((a) => (
                    <li key={a.asset_id} className="flex flex-col gap-1 px-3 py-2">
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-medium">{a.asset_name}</span>
                        <Badge variant={a.allowed ? "success" : "danger"}>{a.allowed ? t("assetAllowed") : t("assetBlocked")}</Badge>
                      </div>
                      {a.failed_checks.length > 0 ? (
                        <ul className="text-xs text-muted-foreground">
                          {a.failed_checks.map((code) => (
                            <li key={code}>• {checkLabel(code)}</li>
                          ))}
                        </ul>
                      ) : null}
                    </li>
                  ))}
                </ul>
              </div>
            ) : null}
          </>
        )}
      </CardContent>
    </Card>
  );
}
