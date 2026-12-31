import type { Metadata } from "next";
import { getTranslations, setRequestLocale } from "next-intl/server";
import { redirect } from "@/i18n/navigation";
import { getSession } from "@/lib/server-api";
import { homePathFor } from "@/lib/roles";
import { MfaFlow } from "@/components/auth/mfa-flow";

export async function generateMetadata({ params }: PageProps<"/[locale]/mfa">): Promise<Metadata> {
  const { locale } = await params;
  const t = await getTranslations({ locale: locale as "ro" | "en", namespace: "Mfa" });
  return { title: t("verifyTitle"), robots: { index: false } };
}

export default async function MfaPage({ params, searchParams }: PageProps<"/[locale]/mfa">) {
  const { locale: raw } = await params;
  const locale = raw as "ro" | "en";
  setRequestLocale(locale);
  const confirmLink = (await searchParams).sso === "confirm";
  const session = await getSession(locale);
  if (!session) return redirect({ href: "/login", locale });
  if (session.status === "authenticated") return redirect({ href: confirmLink ? "/link-account" : homePathFor(session.user), locale });
  return <MfaFlow status={session.status} confirmLink={confirmLink} hasKeys={session.has_keys} codesOff={session.codes_off} />;
}
