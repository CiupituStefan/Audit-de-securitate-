"use client";

import { useTranslations } from "next-intl";
import { AlertTriangle, RotateCcw } from "lucide-react";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";

export default function AppError({ reset }: { error: Error & { digest?: string }; reset: () => void }) {
  const t = useTranslations("Errors");
  const tc = useTranslations("Common");
  return (
    <div className="mx-auto flex max-w-xl flex-col gap-4 py-10">
      <Alert variant="error">
        <AlertTriangle aria-hidden />
        <div>
          <p className="font-medium">{t("routeErrorTitle")}</p>
          <p>{t("routeErrorBody")}</p>
        </div>
      </Alert>
      <Button variant="outline" className="w-fit" onClick={reset}>
        <RotateCcw aria-hidden />
        {tc("retry")}
      </Button>
    </div>
  );
}
