/**
 * Same-origin backend-for-frontend proxy: /api/* -> FastAPI.
 *
 * The browser only ever talks to the web origin, so session cookies stay
 * first-party (SameSite=Lax, HttpOnly) and no CORS is needed. The upstream URL is
 * read at request time (API_INTERNAL_URL), so the same build runs in every
 * environment. Only an allow-list of headers is forwarded in each direction.
 */
import type { NextRequest } from "next/server";
import { clientIpFromForwardedFor, trustedHopsFromEnv } from "@/lib/client-ip";
import { localRedirect } from "@/lib/sso";

export const dynamic = "force-dynamic";

const REQUEST_HEADERS = ["accept", "accept-language", "content-type", "cookie", "idempotency-key", "origin", "user-agent", "x-csrf-token", "x-request-id"];
// content-disposition / content-security-policy: document downloads (attachment + sandbox).
// x-content-sha256: integrity hash of a file; x-log-events: how many events a log file has.
const RESPONSE_HEADERS = [
  "content-type",
  "retry-after",
  "x-request-id",
  "cache-control",
  "content-disposition",
  "content-security-policy",
  "x-content-sha256",
  "x-log-events",
];

function upstream(): string {
  return process.env.API_INTERNAL_URL ?? "http://localhost:8000";
}

async function forward(request: NextRequest, { params }: { params: Promise<{ path: string[] }> }) {
  const { path } = await params;
  const target = new URL(`/api/${path.map(encodeURIComponent).join("/")}`, upstream());
  target.search = request.nextUrl.search;

  const headers = new Headers();
  for (const name of REQUEST_HEADERS) {
    const value = request.headers.get(name);
    if (value) headers.set(name, value);
  }
  // Preserve the client address for rate limiting and audit logs. Only the
  // right-most, infrastructure-written entries are trusted (see lib/client-ip.ts);
  // the API in turn trusts X-Forwarded-For only from this proxy
  // (uvicorn --forwarded-allow-ips). Set TRUSTED_PROXY_HOPS to the number of load
  // balancers in front of this server.
  const clientIp = clientIpFromForwardedFor(
    request.headers.get("x-forwarded-for"),
    trustedHopsFromEnv(process.env.TRUSTED_PROXY_HOPS),
  );
  if (clientIp) headers.set("x-forwarded-for", clientIp);

  const hasBody = !["GET", "HEAD"].includes(request.method);
  let res: Response;
  try {
    res = await fetch(target, {
      method: request.method,
      headers,
      body: hasBody ? await request.arrayBuffer() : undefined,
      redirect: "manual",
      cache: "no-store",
    });
  } catch {
    return Response.json(
      { error: { code: "server.unavailable", message: "Service unavailable" } },
      { status: 502, headers: { "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'" } },
    );
  }

  const out = new Headers();
  for (const name of RESPONSE_HEADERS) {
    const value = res.headers.get(name);
    if (value) out.set(name, value);
  }
  // Sprint 13: the single sign-on callback answers with a redirect to a page of this site.
  const location = localRedirect(res.headers.get("location"));
  if (location) out.set("location", location);
  for (const cookie of res.headers.getSetCookie()) out.append("set-cookie", cookie);
  return new Response(res.status === 204 ? null : res.body, { status: res.status, headers: out });
}

export { forward as GET, forward as POST, forward as PUT, forward as PATCH, forward as DELETE };
