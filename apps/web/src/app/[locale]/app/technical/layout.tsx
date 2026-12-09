import { setRequestLocale } from "next-intl/server";
import { getSession } from "@/lib/server-api";
import { TechnicalNav } from "@/components/technical/technical-nav";

export default async function TechnicalLayout({ children, params }: LayoutProps<"/[locale]/app/technical">) {
  const { locale: raw } = await params;
  const locale = raw as "ro" | "en";
  setRequestLocale(locale);
  const session = await getSession(locale);
  return (
    <div className="mx-auto flex max-w-6xl flex-col gap-6">
      <TechnicalNav isPlatformAdmin={Boolean(session?.user.is_platform_admin)} />
      {children}
    </div>
  );
}
