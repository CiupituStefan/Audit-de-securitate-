"use client";

import { useLocale, useTranslations } from "next-intl";
import { useId, useState } from "react";
import { Loader2 } from "lucide-react";
import { useRouter } from "@/i18n/navigation";
import { ApiError, apiFetch } from "@/lib/api";
import { SEVERITIES, type FindingStatus, tx } from "@/lib/technical";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Select } from "@/components/ui/select";
import { Textarea } from "@/components/ui/textarea";

/** Human review of a finding. Only transitions offered by the API are listed. */
export function FindingReview({ auditId, findingId, transitions }: { auditId: string; findingId: string; transitions: FindingStatus[] }) {
  const t = useTranslations("Technical");
  const locale = useLocale();
  const router = useRouter();
  const id = useId();
  const [status, setStatus] = useState<FindingStatus | "">(transitions[0] ?? "");
  const [note, setNote] = useState("");
  const [cve, setCve] = useState("");
  const [severity, setSeverity] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [fields, setFields] = useState<Record<string, string>>({});
  const [saved, setSaved] = useState(false);
  if (transitions.length === 0) return null;
  const needsNote = status === "CONFIRMED" || status === "REJECTED";

  return (
    <form
      className="flex flex-col gap-3 rounded-md border bg-muted/30 p-3"
      onSubmit={async (e) => {
        e.preventDefault();
        if (needsNote && !note.trim()) {
          setFields({ note: t("required") });
          return;
        }
        setBusy(true);
        setError(null);
        setFields({});
        try {
          await apiFetch(`/audits/${auditId}/technical/findings/${findingId}/review`, {
            method: "POST",
            locale,
            body: { status, note: note.trim() || null, cve: cve.trim() || null, severity: severity || null },
          });
          setSaved(true);
          setNote("");
          router.refresh();
        } catch (err) {
          if (err instanceof ApiError) {
            setFields(err.fields);
            setError(err.message);
          } else setError(t("loadError"));
        } finally {
          setBusy(false);
        }
      }}
    >
      <p className="text-xs font-medium text-muted-foreground">{t("reviewTitle")}</p>
      <div className="grid gap-3 sm:grid-cols-3">
        <Field id={`${id}-status`} label={t("newStatus")}>
          <Select value={status} onChange={(e) => setStatus(e.target.value as FindingStatus)}>
            {transitions.map((s) => (
              <option key={s} value={s}>
                {tx(t, `findingStatus.${s}`)}
              </option>
            ))}
          </Select>
        </Field>
        <Field id={`${id}-severity`} label={t("severityOverride")} error={fields.severity}>
          <Select value={severity} onChange={(e) => setSeverity(e.target.value)}>
            <option value="">{t("keepSeverity")}</option>
            {SEVERITIES.map((s) => (
              <option key={s} value={s}>
                {tx(t, `severity.${s}`)}
              </option>
            ))}
          </Select>
        </Field>
        <Field id={`${id}-cve`} label={t("cve")} error={fields.cve}>
          <Input value={cve} maxLength={20} placeholder="CVE-2024-12345" onChange={(e) => setCve(e.target.value)} />
        </Field>
      </div>
      <Field id={`${id}-note`} label={t("note")} help={t("noteHelp")} error={fields.note}>
        <Textarea value={note} maxLength={2000} className="min-h-12" onChange={(e) => setNote(e.target.value)} />
      </Field>
      {error ? <Alert variant="error">{error}</Alert> : null}
      {saved ? <p role="status" className="text-xs text-success">{t("reviewSaved")}</p> : null}
      <div>
        <Button type="submit" size="sm" disabled={busy}>
          {busy ? <Loader2 className="animate-spin" aria-hidden /> : null}
          {t("saveReview")}
        </Button>
      </div>
    </form>
  );
}
