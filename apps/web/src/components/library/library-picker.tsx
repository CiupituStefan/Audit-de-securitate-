"use client";

import { useLocale, useTranslations } from "next-intl";
import { createContext, useContext, useState, type ReactNode } from "react";
import { Library, Loader2 } from "lucide-react";
import { ApiError, apiFetch } from "@/lib/api";
import type { Reusable } from "@/lib/library";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Field } from "@/components/ui/field";
import { Select } from "@/components/ui/select";

const LibraryAccess = createContext(false);

/** Sprint 10: enables "choose from library" below it (UI hint; the API re-checks). */
export function LibraryAccessProvider({ enabled, children }: { enabled: boolean; children: ReactNode }) {
  return <LibraryAccess.Provider value={enabled}>{children}</LibraryAccess.Provider>;
}

export function useLibraryAccess(): boolean {
  return useContext(LibraryAccess);
}

/**
 * "Choose from library": answers a request or a FILE question with a version from the
 * client's library. The API shares the version with the audit (a restricted one must
 * already be shared and approved), copies it through the same quarantine and antivirus
 * scan and records where it came from.
 */
export function LibraryPicker<R>({
  auditId,
  path,
  version,
  onDone,
  testId,
}: {
  auditId: string;
  /** API path that receives `{ library_version_id }`. */
  path: string;
  version?: number;
  onDone: (result: R) => void;
  testId: string;
}) {
  const t = useTranslations("Documents");
  const tc = useTranslations("Common");
  const locale = useLocale();
  const [open, setOpen] = useState(false);
  const [items, setItems] = useState<Reusable[] | null>(null);
  const [chosen, setChosen] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function load() {
    setOpen(true);
    setError(null);
    try {
      const list = await apiFetch<Reusable[]>(`/audits/${auditId}/documents/reusable`, { locale });
      setItems(list);
      setChosen(list.find((i) => i.usable)?.version_id ?? "");
    } catch (err) {
      setError(err instanceof ApiError ? err.message : tc("retry"));
      setItems([]);
    }
  }

  async function submit() {
    if (!chosen) return setError(t("errors.choose"));
    setBusy(true);
    setError(null);
    try {
      const r = await apiFetch<R>(path, { method: "POST", locale, body: { library_version_id: chosen, ...(version ? { version } : {}) } });
      setOpen(false);
      onDone(r);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : tc("retry"));
    } finally {
      setBusy(false);
    }
  }

  if (!open)
    return (
      <Button type="button" size="sm" variant="outline" className="self-start" onClick={() => void load()} data-testid={`${testId}-open`}>
        <Library aria-hidden /> {t("fromLibrary")}
      </Button>
    );
  return (
    <div className="flex flex-col gap-2 rounded-md border p-2" data-testid={testId}>
      {error ? <Alert variant="error">{error}</Alert> : null}
      {items === null ? (
        <Loader2 className="animate-spin" aria-label={tc("loading")} />
      ) : items.length === 0 ? (
        <p className="text-xs text-muted-foreground">{t("libraryEmptyPicker")}</p>
      ) : (
        <Field id={`${testId}-select`} label={t("chooseVersion")} help={t("fromLibraryHelp")}>
          <Select value={chosen} onChange={(e) => setChosen(e.target.value)} data-testid={`${testId}-select`}>
            <option value="">—</option>
            {items.map((i) => (
              <option key={i.version_id} value={i.version_id} disabled={!i.usable}>
                {i.reference} · {i.title} · v{i.version_number}
                {i.usable ? "" : ` (${t("needsApprovedShare")})`}
              </option>
            ))}
          </Select>
        </Field>
      )}
      <div className="flex gap-2">
        <Button type="button" size="sm" disabled={busy || !items?.length} onClick={() => void submit()} data-testid={`${testId}-submit`}>
          {busy ? <Loader2 className="animate-spin" aria-hidden /> : null}
          {t("useDocument")}
        </Button>
        <Button type="button" size="sm" variant="ghost" onClick={() => setOpen(false)}>
          {tc("cancel")}
        </Button>
      </div>
    </div>
  );
}
