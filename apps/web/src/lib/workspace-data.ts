import "server-only";
import { serverApi, serverApiJson } from "./server-api";
import type { LogEvent } from "./security-log";
import type { DashboardSummary } from "./types";

export async function loadWorkspace(orgId: string, locale: string) {
  const [summary, eventsRes] = await Promise.all([
    serverApiJson<DashboardSummary>(`/organizations/${orgId}/dashboard`, locale),
    serverApi(`/organizations/${orgId}/audit-events?limit=10`, locale),
  ]);
  // 403 => role lacks audit_log:read; represented as null (not an empty list).
  const events = eventsRes.ok ? ((await eventsRes.json()) as LogEvent[]) : null;
  return { summary, events };
}
