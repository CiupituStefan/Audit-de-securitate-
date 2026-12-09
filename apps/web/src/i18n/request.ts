import { hasLocale } from "next-intl";
import { getRequestConfig } from "next-intl/server";
import { routing } from "./routing";

export default getRequestConfig(async ({ requestLocale }) => {
  const requested = await requestLocale;
  const locale = hasLocale(routing.locales, requested) ? requested : routing.defaultLocale;
  return {
    locale,
    timeZone: "Europe/Bucharest",
    messages: (await import(`../messages/${locale}.json`)).default,
    formats: {
      dateTime: {
        short: { day: "2-digit", month: "short", year: "numeric" },
        full: { day: "2-digit", month: "long", year: "numeric", hour: "2-digit", minute: "2-digit" },
      },
    },
  };
});
