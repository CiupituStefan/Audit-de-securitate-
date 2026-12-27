import createMiddleware from "next-intl/middleware";
import { NextRequest, NextResponse } from "next/server";
import { isAppLocale, routing } from "./i18n/routing";
import { buildCsp, cspReportOnly, newNonce } from "./lib/csp";

const intl = createMiddleware(routing);
const COOKIE = "NEXT_LOCALE";
const ONE_YEAR = 60 * 60 * 24 * 365;

/**
 * Locale handling:
 *  - Romanian is the default; the browser's Accept-Language is deliberately ignored.
 *  - A path without locale (e.g. "/") redirects to the language the user last chose
 *    (NEXT_LOCALE cookie), otherwise to /ro.
 *  - Visiting a locale-prefixed path records that choice in the cookie.
 * Content-Security-Policy: every page gets one, with a new nonce. Next.js reads the nonce
 * from the request header and puts it on its own scripts, so pages are rendered per request.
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

  const csp = buildCsp(newNonce(), { dev: process.env.NODE_ENV === "development" });
  const headers = new Headers(request.headers);
  headers.set("content-security-policy", csp);
  const response = intl(new NextRequest(request, { headers }));
  response.headers.set(cspReportOnly() ? "Content-Security-Policy-Report-Only" : "Content-Security-Policy", csp);
  if (saved !== first) {
    response.cookies.set(COOKIE, first, { path: "/", maxAge: ONE_YEAR, sameSite: "lax" });
  }
  return response;
}

export const config = {
  // Everything but the API, the build output and the files of public/. An unknown address
  // with a dot in it is a page too (404).
  matcher: ["/((?!api/|_next/|icon\\.svg$).*)"],
};
