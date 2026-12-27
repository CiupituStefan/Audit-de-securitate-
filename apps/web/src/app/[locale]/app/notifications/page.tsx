import type { Metadata } from "next";
import { getTranslations, setRequestLocale } from "next-intl/server";
import { load } from "@/lib/audit-data";
import type { NotificationPage } from "@/lib/types";
import { NotificationList } from "@/components/notifications/notification-list";
import { Alert } from "@/components/ui/alert";
import { Link } from "@/i18n/navigation";

export async function generateMetadata({ params }: PageProps<"/[locale]/app/notifications">): Promise<Metadata> {
  const { locale } = await params;
  const t = await getTranslations({ locale: locale as "ro" | "en", namespace: "Notifications" });
  return { title: t("title"), robots: { index: false } };
}

export default async function NotificationsPage({ params }: PageProps<"/[locale]/app/notifications">) {
  const { locale: raw } = await params;
  const locale = raw as "ro" | "en";
  setRequestLocale(locale);
  const t = await getTranslations("Notifications");
  const res = await load<NotificationPage>("/notifications?limit=100", locale);
  return (
    <div className="mx-auto flex max-w-4xl flex-col gap-6">
      <div className="flex flex-col gap-1">
        <h1 className="text-2xl font-semibold tracking-tight">{t("title")}</h1>
        <p className="text-sm text-muted-foreground">
          {t("subtitle")}{" "}
          <Link href="/app/settings#notifications" className="text-primary underline underline-offset-2 hover:no-underline">
            {t("preferencesLink")}
          </Link>
        </p>
      </div>
      {res.ok ? <NotificationList items={res.data.items} unread={res.data.unread} /> : <Alert variant="error">{t("loadError")}</Alert>}
    </div>
  );
}
