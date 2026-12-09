import { defineRouting } from "next-intl/routing";

export const locales = ["ro", "en"] as const;
export type AppLocale = (typeof locales)[number];

export const routing = defineRouting({
  locales,
  defaultLocale: "ro",
  localePrefix: "always",
  // Romanian is the default; never auto-switch from the browser language. The user
  // choice (NEXT_LOCALE cookie or account preference) is what changes the language.
  localeDetection: false,
  // The NEXT_LOCALE preference cookie is managed explicitly in src/proxy.ts.
  localeCookie: false,
});

export function isAppLocale(value: string | undefined | null): value is AppLocale {
  return !!value && (locales as readonly string[]).includes(value);
}
