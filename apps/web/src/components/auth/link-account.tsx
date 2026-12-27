"use client";

import { useLocale, useTranslations } from "next-intl";
import { useEffect, useState } from "react";
import { Loader2 } from "lucide-react";
import { Link, useRouter } from "@/i18n/navigation";
import { ApiError, apiFetch } from "@/lib/api";
import type { homePathFor } from "@/lib/roles";
import type { PendingLink } from "@/lib/sso";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";

/** The request lives in a cookie only the API reads, so it is loaded from the browser. */
export function LinkAccount({ home, accountEmail }: { home: ReturnType<typeof homePathFor>; accountEmail: string }) {
  const t = useTranslations("LinkAccount");
  const locale = useLocale();
  const router = useRouter();
  const [pending, setPending] = useState<PendingLink | null | undefined>(undefined);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    apiFetch<PendingLink>("/auth/sso/link", { locale })
      .then((p) => active && setPending(p))
      .catch(() => active && setPending(null));
    return () => {
      active = false;
    };
  }, [locale]);

  async function answer(method: "POST" | "DELETE") {
    setBusy(true);
    setError(null);
    try {
      await apiFetch("/auth/sso/link", { method, locale });
      router.replace(home);
      router.refresh();
    } catch (err) {
      setError(err instanceof ApiError && err.code !== "network" ? err.message : t("network"));
      setBusy(false);
    }
  }

  return (
    <div className="flex flex-col gap-6">
      <h1 className="text-2xl font-semibold tracking-tight">{t("title")}</h1>
      {pending === undefined ? (
        <p role="status" className="flex items-center gap-2 text-sm text-muted-foreground">
          <Loader2 className="size-4 animate-spin" aria-hidden /> {t("loading")}
        </p>
      ) : null}
      {pending === null ? (
        <>
          <Alert variant="warning" data-testid="link-expired">
            {t("expired")}
          </Alert>
          <Link href={home} className="text-sm font-medium text-primary hover:underline">
            {t("continue")}
          </Link>
        </>
      ) : null}
      {pending ? (
        <>
          <p className="text-sm">{t("question", { organization: pending.organization_name })}</p>
          <dl className="grid gap-x-4 gap-y-1 rounded-md border bg-card p-4 text-sm sm:grid-cols-[auto_1fr]" data-testid="link-details">
            <dt className="text-muted-foreground">{t("companyAccount")}</dt>
            <dd className="break-all font-medium">{pending.company_email}</dd>
            <dt className="text-muted-foreground">{t("provider")}</dt>
            <dd className="break-words">{pending.connection_name}</dd>
            <dt className="text-muted-foreground">{t("platformAccount")}</dt>
            <dd className="break-all">{accountEmail}</dd>
          </dl>
          <p className="text-sm text-muted-foreground">{t("effect")}</p>
          {error ? <Alert variant="error">{error}</Alert> : null}
          <div className="flex flex-col gap-2">
            <Button size="lg" disabled={busy} onClick={() => answer("POST")}>
              {busy ? <Loader2 className="animate-spin" aria-hidden /> : null}
              {t("confirm")}
            </Button>
            <Button size="lg" variant="ghost" disabled={busy} onClick={() => answer("DELETE")}>
              {t("decline")}
            </Button>
          </div>
        </>
      ) : null}
    </div>
  );
}
