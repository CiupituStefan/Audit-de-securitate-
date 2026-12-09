"use client";

import { useLocale, useTranslations } from "next-intl";
import { LogOut } from "lucide-react";
import { useRouter } from "@/i18n/navigation";
import { apiFetch } from "@/lib/api";
import { Button } from "@/components/ui/button";

export function SignOutButton() {
  const t = useTranslations("Nav");
  const locale = useLocale();
  const router = useRouter();
  return (
    <Button
      variant="ghost"
      size="sm"
      onClick={async () => {
        await apiFetch("/auth/logout", { method: "POST", locale }).catch(() => undefined);
        router.replace("/login");
        router.refresh();
      }}
    >
      <LogOut aria-hidden />
      <span className="hidden sm:inline">{t("signOut")}</span>
    </Button>
  );
}
