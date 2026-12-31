import type { Metadata } from "next";
import { setRequestLocale } from "next-intl/server";
import { LegalTextPage } from "@/components/layout/public-page";
import { legalText } from "@/content/legal";
import { operatorFromEnv } from "@/lib/operator";

// The operator's details are read when the page is asked for, not when it is built.
export const dynamic = "force-dynamic";

type Props = PageProps<"/[locale]/cookies">;

export async function generateMetadata({ params }: Props): Promise<Metadata> {
  const { locale } = await params;
  return { title: legalText("cookies", locale as "ro" | "en", operatorFromEnv(process.env)).title };
}

export default async function Page({ params }: Props) {
  const locale = (await params).locale as "ro" | "en";
  setRequestLocale(locale);
  return <LegalTextPage page="cookies" locale={locale} />;
}
