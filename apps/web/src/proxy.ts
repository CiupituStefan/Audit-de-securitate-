import createMiddleware from "next-intl/middleware";
import { NextResponse, type NextRequest } from "next/server";
import { isAppLocale, routing } from "./i18n/routing";

const intl = createMiddleware(routing);
const COOKIE = "NEXT_LOCALE";
const ONE_YEAR = 60 * 60 * 24 * 365;

/**
 * Locale handling:
 *  - Romanian is the default; the browser's Accept-Language is deliberately ignored.
 *  - A path without locale (e.g. "/") redirects to the language the user last chose
 *    (NEXT_LOCALE cookie), otherwise to /ro.
 *  - Visiting a locale-prefixed path records that choice in the cookie.
 * Authentication is NOT decided here: the authoritative check happens server-side
 * against the API in app/[locale]/app/layout.tsx.
 */
export default function proxy(request: NextRequest) {
  const { pathname, search } = request.nextUrl;
  const first = pathname.split("/")[1];
  const saved = request.cookies.get(COOKIE)?.value;

  if (!isAppLocale(first)) {
    const locale = isAppLocale(saved) ? saved : routing.defaultLocale;
    const url = request.nextUrl.clone();
    url.pathname = `/${locale}${pathname === "/" ? "" : pathname}`;
    url.search = search;
    return NextResponse.redirect(url);
  }

  const response = intl(request);
  if (saved !== first) {
    response.cookies.set(COOKIE, first, { path: "/", maxAge: ONE_YEAR, sameSite: "lax" });
  }
  return response;
}

export const config = {
  matcher: ["/((?!api|_next|_vercel|.*\\..*).*)"],
};
