import { getTranslations } from "next-intl/server";
import { Link } from "@/i18n/navigation";
import { Logo } from "@/components/brand/logo";

export async function SiteFooter() {
  const t = await getTranslations("Footer");
  return (
    <footer className="border-t border-white/10 bg-ink text-ink-muted">
      <div className="mx-auto flex max-w-6xl flex-col gap-6 px-4 py-10 text-sm sm:px-6">
        <div className="flex flex-col gap-6 sm:flex-row sm:items-start sm:justify-between">
          <div className="flex flex-col gap-2">
            <Logo inverse />
            <p>{t("tagline")}</p>
          </div>
          <nav aria-label={t("links")}>
            <ul className="flex flex-wrap gap-x-6 gap-y-3">
              {(["contact", "privacy", "terms", "cookies"] as const).map((k) => (
                <li key={k}>
                  <Link href={`/${k}`} className="hover:text-white hover:underline">
                    {t(k)}
                  </Link>
                </li>
              ))}
            </ul>
          </nav>
        </div>
        <p>{t("rights", { year: new Date().getFullYear() })}</p>
      </div>
    </footer>
  );
}
