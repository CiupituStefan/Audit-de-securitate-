import "server-only";
import { cookies } from "next/headers";
import type { SessionInfo } from "./types";

const API_INTERNAL_URL = process.env.API_INTERNAL_URL ?? "http://localhost:8000";

/** Server-side API call forwarding the user's session cookie. Never cached. */
export async function serverApi(path: string, locale: string): Promise<Response> {
  const cookieStore = await cookies();
  const session = cookieStore.get("ca_session");
  return fetch(`${API_INTERNAL_URL}/api/v1${path}`, {
    headers: {
      Accept: "application/json",
      "Accept-Language": locale,
      ...(session ? { Cookie: `ca_session=${session.value}` } : {}),
    },
    cache: "no-store",
  });
}

export async function getSession(locale: string): Promise<SessionInfo | null> {
  const cookieStore = await cookies();
  if (!cookieStore.get("ca_session")) return null;
  try {
    const res = await serverApi("/auth/session", locale);
    if (!res.ok) return null;
    return (await res.json()) as SessionInfo;
  } catch {
    return null;
  }
}

export async function serverApiJson<T>(path: string, locale: string): Promise<T | null> {
  const res = await serverApi(path, locale);
  if (!res.ok) return null;
  return (await res.json()) as T;
}
