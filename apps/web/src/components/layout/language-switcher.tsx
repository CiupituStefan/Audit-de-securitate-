"use client";

import { useLocale, useTranslations } from "next-intl";
import { useTransition } from "react";
import { Languages } from "lucide-react";
import { usePathname, useRouter } from "@/i18n/navigation";
import { locales, type AppLocale } from "@/i18n/routing";
import { apiFetch } from "@/lib/api";
import { cn } from "@/lib/utils";

/**
 * Switches the UI language. The choice is stored in the NEXT_LOCALE cookie by
 * next-intl and, for signed-in users, persisted to the account (PATCH /users/me)
 * so that emails and reports use the same language.
 */
export function LanguageSwitcher({
  persistToAccount = false,
  inverse = false,
}: {
  persistToAccount?: boolean;
  inverse?: boolean;
}) {
  const t = useTranslations("Language");
  const locale = useLocale();
  const router = useRouter();
  const pathname = usePathname();
  const [pending, startTransition] = useTransition();

  function change(next: AppLocale) {
    if (next === locale) return;
    startTransition(async () => {
      if (persistToAccount) {
        await apiFetch("/users/me", { method: "PATCH", body: { locale: next }, locale: next }).catch(() => {
          /* non-blocking: UI language still switches */
        });
      }
      router.replace(pathname, { locale: next });
      router.refresh();
    });
  }

  return (
    <div
      role="group"
      aria-label={t("switchTo")}
      className={cn(
        "inline-flex items-center gap-1 rounded-md border p-0.5 text-xs",
        inverse ? "border-white/15" : "border-border bg-card",
        pending && "opacity-60",
      )}
    >
      <Languages aria-hidden className={cn("ml-1.5 size-3.5", inverse ? "text-ink-muted" : "text-muted-foreground")} />
      {locales.map((l) => (
        <button
          key={l}
          type="button"
          lang={l}
          onClick={() => change(l)}
          aria-pressed={l === locale}
          title={t(l)}
          className={cn(
            "rounded px-2 py-1 font-semibold uppercase tracking-wide transition-colors",
            l === locale
              ? inverse
                ? "bg-white/15 text-white"
                : "bg-primary text-primary-foreground"
              : inverse
                ? "text-ink-muted hover:text-white"
                : "text-muted-foreground hover:text-foreground",
          )}
        >
          {l}
        </button>
      ))}
    </div>
  );
}
