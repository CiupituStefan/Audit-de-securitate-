import { getTranslations } from "next-intl/server";
import { Link } from "@/i18n/navigation";
import { Logo } from "@/components/brand/logo";
import { Button } from "@/components/ui/button";
import { LanguageSwitcher } from "./language-switcher";

export async function SiteHeader() {
  const t = await getTranslations("Nav");
  return (
    <header className="sticky top-0 z-40 border-b border-white/10 bg-ink/95 backdrop-blur supports-[backdrop-filter]:bg-ink/85">
      <div className="mx-auto flex h-16 max-w-6xl items-center justify-between gap-4 px-4 sm:px-6">
        <Link href="/" aria-label="CYBERAUDIT PRO">
          <Logo inverse compact />
        </Link>
        <nav aria-label={t("platform")} className="hidden items-center gap-1 md:flex">
          <Button asChild variant="ghost-inverse" size="sm">
            <Link href="/#platform">{t("platform")}</Link>
          </Button>
          <Button asChild variant="ghost-inverse" size="sm">
            <Link href="/#methodology">{t("methodology")}</Link>
          </Button>
          <Button asChild variant="ghost-inverse" size="sm">
            <Link href="/#security">{t("security")}</Link>
          </Button>
        </nav>
        <div className="flex items-center gap-2 sm:gap-3">
          <LanguageSwitcher inverse />
          <Button asChild variant="inverse" size="sm">
            <Link href="/login">{t("signIn")}</Link>
          </Button>
        </div>
      </div>
    </header>
  );
}
