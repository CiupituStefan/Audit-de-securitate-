"use client";

import { useLocale, useTranslations } from "next-intl";
import { useEffect, useState } from "react";
import { Loader2 } from "lucide-react";
import { useRouter } from "@/i18n/navigation";
import { ApiError, apiFetch } from "@/lib/api";
import type { PdfaValidation, RenderJob, RenderJobStatus } from "@/lib/reports";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";

const ACTIVE: RenderJobStatus[] = ["QUEUED", "RUNNING"];
const VARIANT: Record<RenderJobStatus, "neutral" | "info" | "success" | "danger" | "warning"> = {
  QUEUED: "info",
  RUNNING: "info",
  COMPLETED: "success",
  FAILED: "danger",
  CANCELLED: "warning",
};

/** Poll a render job until it leaves QUEUED/RUNNING (Sprint 06.1: rendering is asynchronous). */
async function waitForJob(path: string, id: string, locale: string, signal: { cancelled: boolean }): Promise<RenderJob> {
  for (let i = 0; i < 600; i++) {
    const job = await apiFetch<RenderJob>(`${path}/render-jobs/${id}`, { locale });
    if (!ACTIVE.includes(job.status) || signal.cancelled) return job;
    await new Promise((r) => setTimeout(r, Math.min(500 + i * 250, 3000)));
  }
  throw new ApiError(0, "timeout", "timeout");
}

async function requestDraft(path: string, format: "pdf" | "html", locale: string, signal: { cancelled: boolean }): Promise<RenderJob> {
  const job = await apiFetch<RenderJob>(`${path}/render-jobs`, { method: "POST", locale, body: { format } });
  return waitForJob(path, job.id, locale, signal);
}

export function PdfaBadge({ validation }: { validation: PdfaValidation | null }) {
  const t = useTranslations("Reports");
  if (!validation) return <Badge variant="neutral">{t("pdfa.none")}</Badge>;
  const variant = validation.status === "PASSED" ? "success" : validation.status === "NOT_EXECUTED" ? "warning" : "danger";
  return (
    <Badge variant={variant} data-testid="pdfa-status" data-status={validation.status}>
      {t(`pdfa.${validation.status}`)}
    </Badge>
  );
}

/** Render jobs of a version: approval rendering and drafts, refreshed while one is active. */
export function RenderJobsPanel({ path, jobs, canCancel }: { path: string; jobs: RenderJob[]; canCancel: boolean }) {
  const t = useTranslations("Reports");
  const locale = useLocale();
  const router = useRouter();
  const [busy, setBusy] = useState<string | null>(null);
  const active = jobs.some((j) => ACTIVE.includes(j.status));
  useEffect(() => {
    if (!active) return;
    const timer = setInterval(() => router.refresh(), 3000);
    return () => clearInterval(timer);
  }, [active, router]);
  if (jobs.length === 0) return null;
  const cancel = async (id: string) => {
    setBusy(id);
    try {
      await apiFetch(`${path}/render-jobs/${id}/cancel`, { method: "POST", locale });
    } finally {
      setBusy(null);
      router.refresh();
    }
  };
  return (
    <ul className="flex flex-col gap-2 text-sm" data-testid="render-jobs">
      {jobs.map((j) => (
        <li key={j.id} className="rounded-md border p-2" data-testid="render-job" data-status={j.status} data-kind={j.kind}>
          <div className="flex flex-wrap items-center gap-2">
            <Badge variant={VARIANT[j.status]}>{t(`job.${j.status}`)}</Badge>
            <span>{t(`job.kind.${j.kind}`)}</span>
            <span className="text-xs text-muted-foreground">
              {t("job.attempts", { n: j.attempts, max: j.max_attempts })}
            </span>
            {ACTIVE.includes(j.status) ? <Loader2 className="size-4 animate-spin" aria-hidden /> : null}
            {j.kind === "approval" && j.pdfa_validation ? <PdfaBadge validation={j.pdfa_validation} /> : null}
          </div>
          {j.error_code ? <p className="mt-1 text-xs text-destructive">{t("job.error", { code: j.error_code })}</p> : null}
          {j.kind === "draft" && j.status === "COMPLETED" && !j.purged_at ? (
            <a
              className="mt-1 inline-block text-xs text-primary hover:underline"
              href={`/api/v1${path}/render-jobs/${j.id}/download?format=${j.output_format === "html" ? "html" : "pdf"}`}
            >
              {t("job.download")}
            </a>
          ) : null}
          {canCancel && ACTIVE.includes(j.status) && !j.cancel_requested_at ? (
            <Button size="sm" variant="outline" className="mt-1" disabled={busy === j.id} onClick={() => cancel(j.id)} data-testid="cancel-job">
              {t("job.cancel")}
            </Button>
          ) : null}
        </li>
      ))}
    </ul>
  );
}

/** Draft download: queue a draft rendering, wait for it, then download it. */
export function DraftDownload({ path, format, label }: { path: string; format: "pdf" | "html"; label: string }) {
  const t = useTranslations("Reports");
  const locale = useLocale();
  const [state, setState] = useState<"idle" | "busy" | "error">("idle");
  const run = async () => {
    setState("busy");
    const signal = { cancelled: false };
    try {
      const job = await requestDraft(path, format, locale, signal);
      if (job.status !== "COMPLETED") throw new ApiError(0, job.error_code ?? "failed", "failed");
      // An API download (attachment), not a page navigation.
      const link = document.createElement("a");
      link.href = `/api/v1${path}/render-jobs/${job.id}/download?format=${format}`;
      link.rel = "noopener";
      document.body.appendChild(link);
      link.click();
      link.remove();
      setState("idle");
    } catch {
      setState("error");
    }
  };
  return (
    <span className="inline-flex items-center gap-2">
      <button type="button" className="text-primary hover:underline disabled:opacity-60" onClick={run} disabled={state === "busy"} data-testid={`draft-${format}`}>
        {label}
      </button>
      {state === "busy" ? <Loader2 className="size-4 animate-spin" aria-label={t("job.QUEUED")} /> : null}
      {state === "error" ? <span className="text-xs text-destructive">{t("previewError")}</span> : null}
    </span>
  );
}

/** HTML preview in a fully sandboxed frame (no scripts, no same-origin). A final version
 *  shows its stored document; a draft is rendered through a draft job. */
export function ReportPreview({ path, final }: { path: string; final: boolean }) {
  const t = useTranslations("Reports");
  const locale = useLocale();
  const [html, setHtml] = useState<string | null>(null);
  const [error, setError] = useState(false);
  useEffect(() => {
    const signal = { cancelled: false };
    const load = async () => {
      let url = `/api/v1${path}/render?format=html`;
      if (!final) {
        const job = await requestDraft(path, "html", locale, signal);
        if (job.status !== "COMPLETED") throw new Error(job.error_code ?? "failed");
        url = `/api/v1${path}/render-jobs/${job.id}/download?format=html`;
      }
      const r = await fetch(url, { credentials: "same-origin", cache: "no-store", headers: { "Accept-Language": locale } });
      if (!r.ok) throw new Error(String(r.status));
      const text = await r.text();
      if (!signal.cancelled) setHtml(text);
    };
    load().catch(() => !signal.cancelled && setError(true));
    return () => {
      signal.cancelled = true;
    };
  }, [path, locale, final]);
  if (error) return <Alert variant="error">{t("previewError")}</Alert>;
  if (html === null) return <p className="text-sm text-muted-foreground">{t("previewLoading")}</p>;
  return <iframe title={t("preview")} sandbox="" srcDoc={html} className="h-[70vh] w-full rounded-md border bg-white" data-testid="report-preview" />;
}
