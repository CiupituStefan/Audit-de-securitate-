import { getTranslations } from "next-intl/server";
import { Link } from "@/i18n/navigation";
import { Button } from "@/components/ui/button";
import { Logo } from "@/components/brand/logo";

export default async function NotFound() {
  const t = await getTranslations("Errors");
  return (
    <main id="main" className="flex flex-1 flex-col items-center justify-center gap-6 p-8 text-center">
      <Logo />
      <div className="space-y-2">
        <p className="font-mono text-sm text-muted-foreground">404</p>
        <h1 className="text-2xl font-semibold">{t("notFoundTitle")}</h1>
        <p className="max-w-md text-muted-foreground">{t("notFoundBody")}</p>
      </div>
      <Button asChild variant="outline">
        <Link href="/">{t("backHome")}</Link>
      </Button>
    </main>
  );
}
