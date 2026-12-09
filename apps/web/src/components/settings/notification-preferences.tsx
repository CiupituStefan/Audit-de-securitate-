"use client";

import { useLocale, useTranslations } from "next-intl";
import { useState } from "react";
import { Loader2 } from "lucide-react";
import { ApiError, apiFetch } from "@/lib/api";
import type { NotificationPreference } from "@/lib/types";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";

export function NotificationPreferences({ initial }: { initial: NotificationPreference[] }) {
  const t = useTranslations("Notifications");
  const tc = useTranslations("Common");
  const locale = useLocale();
  const [prefs, setPrefs] = useState(initial);
  const [busy, setBusy] = useState(false);
  const [status, setStatus] = useState<{ ok: boolean; message: string } | null>(null);

  function toggle(kind: string, channel: "in_app" | "email") {
    setPrefs((p) => p.map((x) => (x.kind === kind ? { ...x, [channel]: !x[channel] } : x)));
  }

  return (
    <form
      method="post"
      className="flex flex-col gap-4"
      onSubmit={async (e) => {
        e.preventDefault();
        setBusy(true);
        setStatus(null);
        try {
          const saved = await apiFetch<NotificationPreference[]>("/notifications/preferences", { method: "PUT", locale, body: prefs });
          setPrefs(saved);
          setStatus({ ok: true, message: tc("saved") });
        } catch (err) {
          setStatus({ ok: false, message: err instanceof ApiError ? err.message : tc("retry") });
        } finally {
          setBusy(false);
        }
      }}
    >
      {status ? <Alert variant={status.ok ? "success" : "error"}>{status.message}</Alert> : null}
      <div className="overflow-x-auto">
        <table className="w-full text-sm">
          <thead>
            <tr className="border-b text-left text-xs text-muted-foreground">
              <th className="py-2 pr-4 font-medium">{t("event")}</th>
              <th className="px-2 py-2 text-center font-medium">{t("inApp")}</th>
              <th className="px-2 py-2 text-center font-medium">{t("email")}</th>
            </tr>
          </thead>
          <tbody>
            {prefs.map((p) => (
              <tr key={p.kind} className="border-b last:border-0">
                <td className="py-2 pr-4">{t(`kinds.${p.kind}`)}</td>
                <td className="px-2 py-2 text-center">
                  <input
                    type="checkbox"
                    className="size-4"
                    aria-label={`${t(`kinds.${p.kind}`)} · ${t("inApp")}`}
                    checked={p.in_app}
                    onChange={() => toggle(p.kind, "in_app")}
                  />
                </td>
                <td className="px-2 py-2 text-center">
                  <input
                    type="checkbox"
                    className="size-4"
                    aria-label={`${t(`kinds.${p.kind}`)} · ${t("email")}`}
                    checked={p.email}
                    onChange={() => toggle(p.kind, "email")}
                  />
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <div>
        <Button type="submit" disabled={busy}>
          {busy ? <Loader2 className="animate-spin" aria-hidden /> : null}
          {t("savePreferences")}
        </Button>
      </div>
    </form>
  );
}
