import { redirect } from "@/i18n/navigation";
import { getSession } from "@/lib/server-api";
import { homePathFor } from "@/lib/roles";

export default async function AppIndex({ params }: PageProps<"/[locale]/app">) {
  const { locale: raw } = await params;
  const locale = raw as "ro" | "en";
  const session = await getSession(locale);
  if (!session) return redirect({ href: "/login", locale });
  return redirect({ href: homePathFor(session.user), locale });
}
