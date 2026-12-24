"use client";

import { useLocale, useTranslations } from "next-intl";
import { useState } from "react";
import { Loader2 } from "lucide-react";
import { ApiError, apiFetch } from "@/lib/api";
import { buildQuery } from "@/lib/audits";
import {
  answerText,
  reviewTone,
  type ControlCount,
  type LinkedAnswer,
} from "@/lib/questionnaire";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Field } from "@/components/ui/field";
import { Select } from "@/components/ui/select";

type T = ReturnType<typeof useTranslations<"Questionnaires">>;
const tk = (t: T, key: string) => t(key as Parameters<T>[0]);

/**
 * Client answers mapped to a compliance control, shown next to the assessment form as
 * information for the auditor. They never set a compliance status by themselves.
 */
export function LinkedAnswers({
  auditId,
  counts,
}: {
  auditId: string;
  counts: ControlCount[];
}) {
  const t = useTranslations("Questionnaires");
  const locale = useLocale() as "ro" | "en";
  const [selected, setSelected] = useState("");
  const [items, setItems] = useState<LinkedAnswer[] | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const yesNo = { yes: t("yes"), no: t("no"), na: t("na") };

  async function pick(value: string) {
    setSelected(value);
    setItems(null);
    setError(null);
    if (!value) return;
    const [framework, control_id] = value.split("|");
    setLoading(true);
    try {
      setItems(
        await apiFetch<LinkedAnswer[]>(
          `/audits/${auditId}/questionnaires/linked${buildQuery({ framework, control_id })}`,
          { locale },
        ),
      );
    } catch (err) {
      setError(err instanceof ApiError ? err.message : t("loadError"));
    } finally {
      setLoading(false);
    }
  }

  if (counts.length === 0)
    return (
      <p className="text-sm text-muted-foreground" data-testid="linked-empty">
        {t("linkedEmpty")}
      </p>
    );
  return (
    <div className="flex flex-col gap-3">
      <p className="text-xs text-muted-foreground">{t("linkedNote")}</p>
      <Field id="linked-control" label={t("control")}>
        <Select
          value={selected}
          onChange={(e) => void pick(e.target.value)}
          data-testid="linked-control"
        >
          <option value="">—</option>
          {counts.map((c) => (
            <option
              key={`${c.framework}|${c.control_id}`}
              value={`${c.framework}|${c.control_id}`}
            >
              {c.framework} {c.control_id} (
              {t("answerCount", { count: c.answers })})
            </option>
          ))}
        </Select>
      </Field>
      {loading ? (
        <Loader2 className="size-4 animate-spin" aria-label={t("loading")} />
      ) : null}
      {error ? <Alert variant="error">{error}</Alert> : null}
      {items ? (
        <ul
          className="flex flex-col gap-2 text-sm"
          data-testid="linked-answers"
        >
          {items.map((a) => (
            <li
              key={`${a.questionnaire_id}:${a.question_key}`}
              className="rounded-md border p-2"
            >
              <p className="text-xs text-muted-foreground">
                {a.questionnaire} ·{" "}
                {tk(t, `statuses.${a.questionnaire_status}`)}
              </p>
              <p className="font-medium break-words">{a.text[locale]}</p>
              <p
                className="whitespace-pre-wrap break-words"
                data-testid="linked-value"
              >
                {a.answered ? (
                  a.question_type === "file" ? (
                    a.files
                      .map((f) => `${f.filename} (${f.scan_status})`)
                      .join(", ")
                  ) : (
                    answerText(
                      {
                        type: a.question_type,
                        options: a.options ?? undefined,
                      },
                      a.value,
                      locale,
                      yesNo,
                    )
                  )
                ) : (
                  <span className="text-muted-foreground">{t("noAnswer")}</span>
                )}
              </p>
              {a.review_status ? (
                <Badge variant={reviewTone(a.review_status)} className="mt-1">
                  {tk(t, `reviews.${a.review_status}`)}
                </Badge>
              ) : (
                <Badge variant="neutral" className="mt-1">
                  {t("notReviewed")}
                </Badge>
              )}
              {a.review_note ? (
                <p className="mt-1 whitespace-pre-wrap text-xs text-muted-foreground">
                  {a.review_note}
                </p>
              ) : null}
            </li>
          ))}
        </ul>
      ) : null}
    </div>
  );
}
