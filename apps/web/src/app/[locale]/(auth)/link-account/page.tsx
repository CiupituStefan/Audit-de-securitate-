import type { Metadata } from "next";
import { getTranslations, setRequestLocale } from "next-intl/server";
import { redirect } from "@/i18n/navigation";
import { getSession } from "@/lib/server-api";
import { homePathFor } from "@/lib/roles";
import { LinkAccount } from "@/components/auth/link-account";

export async function generateMetadata({ params }: PageProps<"/[locale]/link-account">): Promise<Metadata> {
  const { locale } = await params;
  const t = await getTranslations({ locale: locale as "ro" | "en", namespace: "LinkAccount" });
  return { title: t("title"), robots: { index: false } };
}

/** Sprint 13: the owner of an existing account, signed in with password and authenticator,
 * decides once whether the company account opens it from now on. */
export default async function LinkAccountPage({ params }: PageProps<"/[locale]/link-account">) {
  const { locale: raw } = await params;
  const locale = raw as "ro" | "en";
  setRequestLocale(locale);
  const session = await getSession(locale);
  if (!session) return redirect({ href: "/login", locale });
  if (session.status !== "authenticated") return redirect({ href: "/mfa", locale });
  return <LinkAccount home={homePathFor(session.user)} accountEmail={session.user.email} />;
}
