import "server-only";
import { serverApi } from "./server-api";
import type { AuditDetail } from "./types";

export type Loaded<T> = { ok: true; data: T } | { ok: false; status: number };

/** Server-side GET returning the HTTP status on failure (404 vs other errors). */
export async function load<T>(path: string, locale: string): Promise<Loaded<T>> {
  try {
    const res = await serverApi(path, locale);
    if (!res.ok) return { ok: false, status: res.status };
    return { ok: true, data: (await res.json()) as T };
  } catch {
    return { ok: false, status: 503 };
  }
}

export function loadAudit(auditId: string, locale: string) {
  // Only UUIDs are forwarded to the API path.
  if (!/^[0-9a-f-]{36}$/i.test(auditId)) return Promise.resolve({ ok: false, status: 404 } as const);
  return load<AuditDetail>(`/audits/${auditId}`, locale);
}
