"use client";

import type { ApiErrorBody } from "./types";

/** Error returned by the API, already localised by the backend. */
export class ApiError extends Error {
  constructor(
    public status: number,
    public code: string,
    message: string,
    public fields: Record<string, string> = {},
  ) {
    super(message);
  }
}

function readCookie(name: string): string | null {
  const match = document.cookie.split("; ").find((c) => c.startsWith(`${name}=`));
  return match ? decodeURIComponent(match.slice(name.length + 1)) : null;
}

/** Five wrong passwords or codes in a row close the session (R133): the sign-in page says why. */
function failed(status: number, code: string, message: string, locale: string, fields?: Record<string, string>): ApiError {
  if (code === "auth.session_ended") {
    // A whole new page: nothing of the closed session stays in memory.
    // eslint-disable-next-line @next/next/no-location-assign-relative-destination
    window.location.assign(`/${locale}/login?ended=1`);
  }
  return new ApiError(status, code, message, fields);
}

/**
 * Browser-side API client. Calls go to the same origin (/api/v1/*), are proxied by
 * Next.js to FastAPI, carry the session cookie automatically, echo the CSRF cookie
 * in X-CSRF-Token and request localised messages via Accept-Language.
 */
export async function apiFetch<T>(
  path: string,
  {
    method = "GET",
    body,
    locale,
    idempotencyKey,
  }: { method?: string; body?: unknown; locale: string; idempotencyKey?: string },
): Promise<T> {
  const headers: Record<string, string> = { "Accept-Language": locale, Accept: "application/json" };
  if (idempotencyKey) headers["Idempotency-Key"] = idempotencyKey;
  if (body !== undefined) headers["Content-Type"] = "application/json";
  if (method !== "GET") {
    const csrf = readCookie("ca_csrf");
    if (csrf) headers["X-CSRF-Token"] = csrf;
  }
  let response: Response;
  try {
    response = await fetch(`/api/v1${path}`, {
      method,
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
      credentials: "same-origin",
      cache: "no-store",
    });
  } catch {
    throw new ApiError(0, "network", "network");
  }
  if (response.status === 204) return undefined as T;
  const data = (await response.json().catch(() => null)) as unknown;
  if (!response.ok) {
    const err = (data as ApiErrorBody | null)?.error;
    const fields = Object.fromEntries((err?.fields ?? []).map((f) => [f.field, f.message]));
    throw failed(response.status, err?.code ?? "unknown", err?.message ?? response.statusText, locale, fields);
  }
  return data as T;
}

/** Multipart upload through the same-origin proxy (CSRF header + localised errors). */
export async function apiUpload<T>(path: string, form: FormData, locale: string): Promise<T> {
  const headers: Record<string, string> = { "Accept-Language": locale, Accept: "application/json" };
  const csrf = readCookie("ca_csrf");
  if (csrf) headers["X-CSRF-Token"] = csrf;
  let response: Response;
  try {
    response = await fetch(`/api/v1${path}`, { method: "POST", headers, body: form, credentials: "same-origin", cache: "no-store" });
  } catch {
    throw new ApiError(0, "network", "network");
  }
  const data = (await response.json().catch(() => null)) as unknown;
  if (!response.ok) {
    const err = (data as ApiErrorBody | null)?.error;
    const fields = Object.fromEntries((err?.fields ?? []).map((f) => [f.field, f.message]));
    throw failed(response.status, err?.code ?? "unknown", err?.message ?? response.statusText, locale, fields);
  }
  return data as T;
}

/**
 * A file made for this request (POST): kept by the browser, never put in an address.
 * Without `filename` it has the name the API gives it. Returns the headers of the answer.
 */
export async function apiDownload(path: string, body: unknown, filename: string | null, locale: string): Promise<Headers> {
  const headers: Record<string, string> = { "Accept-Language": locale, "Content-Type": "application/json" };
  const csrf = readCookie("ca_csrf");
  if (csrf) headers["X-CSRF-Token"] = csrf;
  let response: Response;
  try {
    response = await fetch(`/api/v1${path}`, { method: "POST", headers, body: JSON.stringify(body), credentials: "same-origin", cache: "no-store" });
  } catch {
    throw new ApiError(0, "network", "network");
  }
  if (!response.ok) {
    const err = ((await response.json().catch(() => null)) as ApiErrorBody | null)?.error;
    throw failed(response.status, err?.code ?? "unknown", err?.message ?? response.statusText, locale);
  }
  const url = URL.createObjectURL(await response.blob());
  const a = document.createElement("a");
  a.href = url;
  a.download = filename ?? /filename="([\w.-]+)"/.exec(response.headers.get("Content-Disposition") ?? "")?.[1] ?? "download";
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 60_000);
  return response.headers;
}
