"use client";

import { useLocale, useTranslations } from "next-intl";
import { useState } from "react";
import { Loader2, Scale } from "lucide-react";
import { Link, useRouter } from "@/i18n/navigation";
import { apiFetch } from "@/lib/api";
import { GROUNDS, STATEMENT_MIN, TEXT_MAX, type ContestationDetail, type Grounds, type TargetKind } from "@/lib/contestation";
import { newIdempotencyKey } from "@/lib/operations";
import { tx } from "@/lib/technical";
import { useAction } from "@/components/operations/use-action";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Field } from "@/components/ui/field";
import { Select } from "@/components/ui/select";
import { Textarea } from "@/components/ui/textarea";

/** "Contested" badge that opens the contestation. */
export function ContestedBadge({ auditId, id, label }: { auditId: string; id: string | null | undefined; label: string | null | undefined }) {
  const t = useTranslations("Contestations");
  if (!id) return null;
  return (
    <Link href={`/app/audits/${auditId}/contestations/${id}`} data-testid="contested-badge">
      <Badge variant="warning">{t("contested", { label: label ?? "" })}</Badge>
    </Link>
  );
}

/** Client side: opens a contestation of one finding or vulnerability. It changes nothing by itself. */
export function ContestItem({ auditId, targetKind, targetId }: { auditId: string; targetKind: TargetKind; targetId: string }) {
  const t = useTranslations("Contestations");
  const tc = useTranslations("Common");
  const locale = useLocale();
  const router = useRouter();
  const { busy, error, run } = useAction();
  const [open, setOpen] = useState(false);
  const [grounds, setGrounds] = useState<Grounds>("false_positive");
  const [statement, setStatement] = useState("");
  const [proposed, setProposed] = useState("");
  const [short, setShort] = useState(false);
  const [key] = useState(() => newIdempotencyKey());
  const id = `contest-${targetId}`;

  if (!open)
    return (
      <Button type="button" size="sm" variant="outline" className="self-start" onClick={() => setOpen(true)} data-testid="contest-open">
        <Scale aria-hidden /> {t("contest")}
      </Button>
    );
  return (
    <form
      className="flex flex-col gap-3 rounded-md border bg-muted/30 p-3"
      data-testid="contest-form"
      noValidate
      onSubmit={(e) => {
        e.preventDefault();
        if (statement.trim().length < STATEMENT_MIN) return setShort(true);
        setShort(false);
        void run(
          "open",
          async () => {
            const c = await apiFetch<ContestationDetail>(`/audits/${auditId}/contestations`, {
              method: "POST",
              locale,
              idempotencyKey: key,
              body: { target_kind: targetKind, target_id: targetId, grounds, statement: statement.trim(), proposed_outcome: proposed.trim() || null },
            });
            router.push(`/app/audits/${auditId}/contestations/${c.id}`);
          },
          { refresh: false },
        );
      }}
    >
      <p className="text-xs text-muted-foreground">{t("contestHelp")}</p>
      {error ? <Alert variant="error">{error}</Alert> : null}
      <Field id={`${id}-grounds`} label={t("groundsLabel")}>
        <Select value={grounds} onChange={(e) => setGrounds(e.target.value as Grounds)} data-testid="contest-grounds">
          {GROUNDS.map((g) => (
            <option key={g} value={g}>
              {tx(t, `grounds.${g}`)}
            </option>
          ))}
        </Select>
      </Field>
      <Field id={`${id}-statement`} label={t("statement")} help={t("statementHelp", { min: STATEMENT_MIN })} error={short ? t("errors.short", { min: STATEMENT_MIN }) : null}>
        <Textarea value={statement} maxLength={TEXT_MAX} onChange={(e) => setStatement(e.target.value)} data-testid="contest-statement" />
      </Field>
      <Field id={`${id}-proposed`} label={`${t("proposed")} (${tc("optional")})`} help={t("proposedHelp")}>
        <Textarea value={proposed} maxLength={TEXT_MAX} className="min-h-16" onChange={(e) => setProposed(e.target.value)} />
      </Field>
      <div className="flex gap-2">
        <Button type="submit" size="sm" disabled={busy !== null} data-testid="contest-submit">
          {busy ? <Loader2 className="animate-spin" aria-hidden /> : null}
          {t("submit")}
        </Button>
        <Button type="button" size="sm" variant="ghost" onClick={() => setOpen(false)}>
          {tc("cancel")}
        </Button>
      </div>
    </form>
  );
}
