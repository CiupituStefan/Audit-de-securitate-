"use client";

import { useLocale, useTranslations } from "next-intl";
import { useState } from "react";
import {
  ArrowDown,
  ArrowUp,
  Eye,
  Loader2,
  Plus,
  Save,
  Trash2,
} from "lucide-react";
import { useRouter } from "@/i18n/navigation";
import { apiFetch } from "@/lib/api";
import type { CatalogFramework } from "@/lib/reports";
import {
  OPS_BY_TYPE,
  QUESTION_TYPES,
  YES_NO_NA,
  editorIssues,
  isLeaf,
  newQuestion,
  newSection,
  parseCondition,
  questionsOf,
  type Bilingual,
  type Condition,
  type ConditionOp,
  type Definition,
  type Question,
  type QuestionType,
  type QuestionnaireTemplate,
  type TemplateVersion,
} from "@/lib/questionnaire";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Select } from "@/components/ui/select";
import { Textarea } from "@/components/ui/textarea";
import { HistoryToggle } from "@/components/operations/history-toggle";
import { useAction } from "@/components/operations/use-action";

type Loc = "ro" | "en";
type T = ReturnType<typeof useTranslations<"Questionnaires">>;
const tk = (t: T, key: string) => t(key as Parameters<T>[0]);

/**
 * Template version editor. Only a DRAFT version can be edited; a published version is
 * frozen by the API and by a database trigger, so a new version is created instead.
 */
export function TemplateEditor({
  template,
  version,
  frameworks,
}: {
  template: QuestionnaireTemplate;
  version: TemplateVersion;
  frameworks: CatalogFramework[];
}) {
  const t = useTranslations("Questionnaires");
  const locale = useLocale() as Loc;
  const router = useRouter();
  const { busy, error, run } = useAction();
  const [defn, setDefn] = useState<Definition>(version.definition);
  const [revision, setRevision] = useState(version.revision);
  const [dirty, setDirty] = useState(false);
  const [preview, setPreview] = useState<Loc | null>(null);
  const draft = version.status === "DRAFT" && !template.archived;
  const issues = editorIssues(defn);
  const base = `/questionnaire-templates/${template.id}`;
  const vbase = `${base}/versions/${version.id}`;
  const hasDraft = template.versions.some((v) => v.status === "DRAFT");

  function update(fn: (d: Definition) => void) {
    setDefn((prev) => {
      const next = structuredClone(prev);
      fn(next);
      return next;
    });
    setDirty(true);
  }
  const keys = () => new Set(questionsOf(defn).map((q) => q.key));
  const sectionKeys = () => new Set(defn.sections.map((s) => s.key));

  async function save(): Promise<number> {
    const r = await apiFetch<TemplateVersion>(vbase, {
      method: "PUT",
      locale,
      body: { revision, definition: defn },
    });
    setRevision(r.revision);
    setDefn(r.definition);
    setDirty(false);
    return r.revision;
  }

  return (
    <div className="flex flex-col gap-4">
      <div className="flex flex-wrap items-center gap-2">
        <Badge
          variant={
            version.status === "PUBLISHED"
              ? "success"
              : version.status === "RETIRED"
                ? "neutral"
                : "warning"
          }
          data-testid="version-status"
        >
          {tk(t, `versionStatuses.${version.status}`)}
        </Badge>
        <span className="text-sm text-muted-foreground">v{version.number}</span>
        {version.definition_sha256 ? (
          <span className="text-xs text-muted-foreground">
            SHA-256{" "}
            <code className="break-all">{version.definition_sha256}</code>
          </span>
        ) : null}
      </div>
      {!draft && version.status !== "DRAFT" ? (
        <Alert variant="info">{t("frozen")}</Alert>
      ) : null}
      {error ? <Alert variant="error">{error}</Alert> : null}

      <div className="flex flex-wrap gap-2">
        {draft ? (
          <>
            <Button
              size="sm"
              disabled={busy !== null || !dirty}
              onClick={() => run("save", save, { refresh: false })}
              data-testid="template-save"
            >
              {busy === "save" ? (
                <Loader2 className="animate-spin" aria-hidden />
              ) : (
                <Save aria-hidden />
              )}
              {t("saveDraft")}
            </Button>
            <Button
              size="sm"
              variant="outline"
              disabled={busy !== null || issues.length > 0}
              onClick={() => {
                if (!window.confirm(t("publishConfirm"))) return;
                void run("publish", async () => {
                  const rev = dirty ? await save() : revision;
                  await apiFetch(`${vbase}/publish`, {
                    method: "POST",
                    locale,
                    body: { revision: rev },
                  });
                });
              }}
              data-testid="template-publish"
            >
              {t("publish")}
            </Button>
          </>
        ) : null}
        {version.status === "PUBLISHED" && !template.archived ? (
          <Button
            size="sm"
            variant="ghost"
            disabled={busy !== null}
            onClick={() => {
              if (!window.confirm(t("retireConfirm"))) return;
              void run("retire", () =>
                apiFetch(`${vbase}/retire`, { method: "POST", locale }),
              );
            }}
            data-testid="template-retire"
          >
            {t("retire")}
          </Button>
        ) : null}
        {version.status !== "DRAFT" && !hasDraft && !template.archived ? (
          <Button
            size="sm"
            variant="outline"
            disabled={busy !== null}
            onClick={() =>
              run(
                "new",
                async () => {
                  const v = await apiFetch<TemplateVersion>(
                    `${base}/versions`,
                    { method: "POST", locale },
                  );
                  router.push(`/app/questionnaires/${template.id}?v=${v.id}`);
                },
                { refresh: false },
              )
            }
            data-testid="template-new-version"
          >
            <Plus aria-hidden /> {t("newVersion")}
          </Button>
        ) : null}
        <Button
          size="sm"
          variant="ghost"
          onClick={() => setPreview(preview ? null : locale)}
          aria-expanded={preview !== null}
          data-testid="template-preview"
        >
          <Eye aria-hidden /> {preview ? t("closePreview") : t("preview")}
        </Button>
        {preview ? (
          <Select
            value={preview}
            onChange={(e) => setPreview(e.target.value as Loc)}
            aria-label={t("previewLanguage")}
            className="w-28"
          >
            <option value="ro">RO</option>
            <option value="en">EN</option>
          </Select>
        ) : null}
      </div>
      {draft && issues.length > 0 ? (
        <Alert variant="warning">
          <span data-testid="template-issues">
            {t("issues", { count: issues.length })}
          </span>{" "}
          {issues
            .slice(0, 5)
            .map((i) => `${i.where}: ${tk(t, `issue.${i.code}`)}`)
            .join(" · ")}
        </Alert>
      ) : null}

      {preview ? <Preview defn={defn} lang={preview} /> : null}

      <Card>
        <CardHeader>
          <CardTitle>{t("general")}</CardTitle>
        </CardHeader>
        <CardContent className="grid gap-3">
          <BilingualInput
            id="tpl-title"
            label={t("titleField")}
            value={defn.title}
            disabled={!draft}
            onChange={(v) => update((d) => void (d.title = v))}
            max={200}
          />
          <BilingualInput
            id="tpl-desc"
            label={t("descriptionField")}
            value={defn.description ?? { ro: "", en: "" }}
            disabled={!draft}
            multiline
            onChange={(v) =>
              update((d) => void (d.description = v.ro || v.en ? v : null))
            }
            max={2000}
          />
        </CardContent>
      </Card>

      {defn.sections.map((s, si) => (
        <Card key={si} data-testid={`section-${s.key}`}>
          <CardHeader>
            <div className="flex flex-wrap items-center justify-between gap-2">
              <CardTitle>
                {t("section")} {si + 1}: {s.title[locale] || s.key}
              </CardTitle>
              {draft ? (
                <div className="flex gap-1">
                  <IconButton
                    label={t("moveUp")}
                    disabled={si === 0}
                    onClick={() => update((d) => swap(d.sections, si, si - 1))}
                    icon={<ArrowUp aria-hidden />}
                  />
                  <IconButton
                    label={t("moveDown")}
                    disabled={si === defn.sections.length - 1}
                    onClick={() => update((d) => swap(d.sections, si, si + 1))}
                    icon={<ArrowDown aria-hidden />}
                  />
                  <IconButton
                    label={t("removeSection")}
                    disabled={defn.sections.length === 1}
                    onClick={() => update((d) => void d.sections.splice(si, 1))}
                    icon={<Trash2 aria-hidden />}
                  />
                </div>
              ) : null}
            </div>
          </CardHeader>
          <CardContent className="flex flex-col gap-3">
            <div className="grid gap-3 sm:grid-cols-[10rem_1fr]">
              <Field id={`sk-${si}`} label={t("key")}>
                <Input
                  value={s.key}
                  disabled={!draft}
                  maxLength={40}
                  onChange={(e) =>
                    update((d) => void (d.sections[si].key = e.target.value))
                  }
                />
              </Field>
              <BilingualInput
                id={`st-${si}`}
                label={t("titleField")}
                value={s.title}
                disabled={!draft}
                onChange={(v) => update((d) => void (d.sections[si].title = v))}
                max={200}
              />
            </div>
            {s.questions.map((q, qi) => (
              <QuestionEditor
                key={qi}
                q={q}
                index={qi}
                draft={draft}
                earlier={questionsOf({
                  ...defn,
                  sections: defn.sections
                    .slice(0, si)
                    .concat([{ ...s, questions: s.questions.slice(0, qi) }]),
                })}
                frameworks={frameworks}
                onChange={(fn) =>
                  update((d) => fn(d.sections[si].questions[qi]))
                }
                onMove={(dir) =>
                  update((d) => swap(d.sections[si].questions, qi, qi + dir))
                }
                onRemove={() =>
                  update((d) => void d.sections[si].questions.splice(qi, 1))
                }
                last={qi === s.questions.length - 1}
              />
            ))}
            {draft ? (
              <AddQuestion
                onAdd={(type) =>
                  update(
                    (d) =>
                      void d.sections[si].questions.push(
                        newQuestion(type, keys()),
                      ),
                  )
                }
                sectionKey={s.key}
              />
            ) : null}
          </CardContent>
        </Card>
      ))}
      {draft ? (
        <Button
          variant="outline"
          className="self-start"
          onClick={() =>
            update((d) => void d.sections.push(newSection(sectionKeys())))
          }
          data-testid="template-add-section"
        >
          <Plus aria-hidden /> {t("addSection")}
        </Button>
      ) : null}
      <HistoryToggle
        path={`${base}/history`}
        label={(h) =>
          t.has(`history.${h.action}` as Parameters<T>[0])
            ? tk(t, `history.${h.action}`)
            : h.action
        }
      />
    </div>
  );
}

function swap<X>(list: X[], i: number, j: number) {
  if (j < 0 || j >= list.length) return;
  [list[i], list[j]] = [list[j], list[i]];
}

function IconButton({
  label,
  icon,
  onClick,
  disabled,
}: {
  label: string;
  icon: React.ReactNode;
  onClick: () => void;
  disabled?: boolean;
}) {
  return (
    <Button
      type="button"
      size="sm"
      variant="ghost"
      aria-label={label}
      title={label}
      onClick={onClick}
      disabled={disabled}
    >
      {icon}
    </Button>
  );
}

function BilingualInput({
  id,
  label,
  value,
  onChange,
  disabled,
  multiline,
  max,
}: {
  id: string;
  label: string;
  value: Bilingual;
  onChange: (v: Bilingual) => void;
  disabled?: boolean;
  multiline?: boolean;
  max: number;
}) {
  const C = multiline ? Textarea : Input;
  return (
    <div className="grid gap-2 sm:grid-cols-2">
      {(["ro", "en"] as const).map((l) => (
        <Field
          key={l}
          id={`${id}-${l}`}
          label={`${label} (${l.toUpperCase()})`}
        >
          <C
            value={value[l]}
            disabled={disabled}
            maxLength={max}
            onChange={(
              e: React.ChangeEvent<HTMLInputElement & HTMLTextAreaElement>,
            ) => onChange({ ...value, [l]: e.target.value })}
            data-testid={`${id}-${l}`}
          />
        </Field>
      ))}
    </div>
  );
}

function AddQuestion({
  onAdd,
  sectionKey,
}: {
  onAdd: (type: QuestionType) => void;
  sectionKey: string;
}) {
  const t = useTranslations("Questionnaires");
  const [type, setType] = useState<QuestionType>("yes_no_na");
  return (
    <div className="flex flex-col gap-2 sm:flex-row sm:items-end">
      <Field id={`add-${sectionKey}`} label={t("questionType")}>
        <Select
          value={type}
          onChange={(e) => setType(e.target.value as QuestionType)}
        >
          {QUESTION_TYPES.map((qt) => (
            <option key={qt} value={qt}>
              {tk(t, `types.${qt}`)}
            </option>
          ))}
        </Select>
      </Field>
      <Button
        type="button"
        size="sm"
        variant="outline"
        onClick={() => onAdd(type)}
        data-testid={`add-question-${sectionKey}`}
      >
        <Plus aria-hidden /> {t("addQuestion")}
      </Button>
    </div>
  );
}

function QuestionEditor({
  q,
  index,
  draft,
  earlier,
  frameworks,
  onChange,
  onMove,
  onRemove,
  last,
}: {
  q: Question;
  index: number;
  draft: boolean;
  earlier: Question[];
  frameworks: CatalogFramework[];
  onChange: (fn: (q: Question) => void) => void;
  onMove: (dir: -1 | 1) => void;
  onRemove: () => void;
  last: boolean;
}) {
  const t = useTranslations("Questionnaires");
  const choice = q.type === "single_choice" || q.type === "multi_choice";
  return (
    <fieldset
      className="flex flex-col gap-3 rounded-md border p-3"
      data-testid={`edit-question-${q.key}`}
    >
      <legend className="px-1 text-sm font-medium">
        {index + 1}. {tk(t, `types.${q.type}`)}
      </legend>
      <div className="flex flex-wrap items-end gap-3">
        <Field id={`qk-${q.key}-${index}`} label={t("key")}>
          <Input
            value={q.key}
            disabled={!draft}
            maxLength={40}
            onChange={(e) => onChange((x) => void (x.key = e.target.value))}
            className="w-40"
          />
        </Field>
        <label className="flex items-center gap-2 pb-2 text-sm">
          <input
            type="checkbox"
            checked={!!q.required}
            disabled={!draft}
            onChange={(e) =>
              onChange((x) => void (x.required = e.target.checked))
            }
          />
          {t("requiredField")}
        </label>
        {draft ? (
          <div className="ml-auto flex gap-1">
            <IconButton
              label={t("moveUp")}
              disabled={index === 0}
              onClick={() => onMove(-1)}
              icon={<ArrowUp aria-hidden />}
            />
            <IconButton
              label={t("moveDown")}
              disabled={last}
              onClick={() => onMove(1)}
              icon={<ArrowDown aria-hidden />}
            />
            <IconButton
              label={t("removeQuestion")}
              onClick={onRemove}
              icon={<Trash2 aria-hidden />}
            />
          </div>
        ) : null}
      </div>
      <BilingualInput
        id={`qt-${q.key}`}
        label={t("questionText")}
        value={q.text}
        disabled={!draft}
        onChange={(v) => onChange((x) => void (x.text = v))}
        max={2000}
      />
      <BilingualInput
        id={`qh-${q.key}`}
        label={t("helpText")}
        value={q.help ?? { ro: "", en: "" }}
        disabled={!draft}
        onChange={(v) =>
          onChange((x) => void (x.help = v.ro || v.en ? v : null))
        }
        max={2000}
      />
      {choice ? (
        <div className="flex flex-col gap-2">
          <p className="text-sm font-medium">{t("options")}</p>
          {(q.options ?? []).map((o, oi) => (
            <div
              key={oi}
              className="grid gap-2 sm:grid-cols-[8rem_1fr_1fr_auto] sm:items-end"
            >
              <Field id={`ok-${q.key}-${oi}`} label={t("key")}>
                <Input
                  value={o.key}
                  disabled={!draft}
                  maxLength={40}
                  onChange={(e) =>
                    onChange((x) => void (x.options![oi].key = e.target.value))
                  }
                />
              </Field>
              {(["ro", "en"] as const).map((l) => (
                <Field
                  key={l}
                  id={`ol-${q.key}-${oi}-${l}`}
                  label={`${t("optionLabel")} (${l.toUpperCase()})`}
                >
                  <Input
                    value={o.label[l]}
                    disabled={!draft}
                    maxLength={200}
                    onChange={(e) =>
                      onChange(
                        (x) => void (x.options![oi].label[l] = e.target.value),
                      )
                    }
                  />
                </Field>
              ))}
              {draft ? (
                <IconButton
                  label={t("removeOption")}
                  onClick={() => onChange((x) => void x.options!.splice(oi, 1))}
                  icon={<Trash2 aria-hidden />}
                />
              ) : null}
            </div>
          ))}
          {draft ? (
            <Button
              type="button"
              size="sm"
              variant="ghost"
              className="self-start"
              onClick={() =>
                onChange(
                  (x) =>
                    void (x.options = [
                      ...(x.options ?? []),
                      {
                        key: `o${(x.options?.length ?? 0) + 1}`,
                        label: { ro: "", en: "" },
                      },
                    ]),
                )
              }
            >
              <Plus aria-hidden /> {t("addOption")}
            </Button>
          ) : null}
        </div>
      ) : null}
      {q.type === "number" ? (
        <div className="flex gap-3">
          {(["min", "max"] as const).map((b) => (
            <Field key={b} id={`qb-${q.key}-${b}`} label={t(b)}>
              <Input
                type="number"
                value={q[b] ?? ""}
                disabled={!draft}
                className="w-36"
                onChange={(e) =>
                  onChange(
                    (x) =>
                      void (x[b] =
                        e.target.value === "" ? null : Number(e.target.value)),
                  )
                }
              />
            </Field>
          ))}
        </div>
      ) : null}
      <ConditionEditor
        q={q}
        earlier={earlier}
        draft={draft}
        onChange={(c) => onChange((x) => void (x.condition = c))}
      />
      <ControlsEditor
        q={q}
        frameworks={frameworks}
        draft={draft}
        onChange={(c) => onChange((x) => void (x.controls = c))}
      />
    </fieldset>
  );
}

function ConditionEditor({
  q,
  earlier,
  draft,
  onChange,
}: {
  q: Question;
  earlier: Question[];
  draft: boolean;
  onChange: (c: Condition | null) => void;
}) {
  const t = useTranslations("Questionnaires");
  const locale = useLocale() as Loc;
  const [advanced, setAdvanced] = useState(
    !!q.condition && !isLeaf(q.condition),
  );
  const [json, setJson] = useState(
    q.condition ? JSON.stringify(q.condition) : "",
  );
  const [bad, setBad] = useState(false);
  const leaf = isLeaf(q.condition) ? q.condition : null;
  const ref = leaf ? earlier.find((e) => e.key === leaf.q) : undefined;
  const ops = ref ? OPS_BY_TYPE[ref.type] : [];

  function defaultValue(r: Question, op: ConditionOp): unknown {
    if (op === "answered") return true;
    if (op === "in" || op === "not_in")
      return [r.type === "yes_no_na" ? "yes" : (r.options?.[0]?.key ?? "")];
    if (r.type === "number") return 0;
    if (r.type === "yes_no_na") return "yes";
    return r.options?.[0]?.key ?? "";
  }

  return (
    <div className="flex flex-col gap-2 rounded bg-muted/40 p-2">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <p className="text-sm font-medium">{t("condition")}</p>
        {draft ? (
          <label className="flex items-center gap-2 text-xs">
            <input
              type="checkbox"
              checked={advanced}
              onChange={(e) => setAdvanced(e.target.checked)}
            />
            {t("advancedCondition")}
          </label>
        ) : null}
      </div>
      {advanced ? (
        <Field
          id={`qc-${q.key}`}
          label={t("conditionJson")}
          help={t("conditionJsonHelp")}
          error={bad ? t("conditionInvalid") : undefined}
        >
          <Textarea
            value={json}
            disabled={!draft}
            rows={3}
            onChange={(e) => {
              setJson(e.target.value);
              const c = parseCondition(e.target.value);
              setBad(c === undefined);
              if (c !== undefined) onChange(c);
            }}
          />
        </Field>
      ) : (
        <div className="flex flex-wrap items-end gap-2">
          <Field id={`qcq-${q.key}`} label={t("showWhen")}>
            <Select
              value={leaf?.q ?? ""}
              disabled={!draft || earlier.length === 0}
              onChange={(e) => {
                const r = earlier.find((x) => x.key === e.target.value);
                if (!r) return onChange(null);
                const op = OPS_BY_TYPE[r.type][0];
                onChange({ q: r.key, op, value: defaultValue(r, op) });
              }}
              data-testid={`condition-${q.key}-question`}
            >
              <option value="">{t("always")}</option>
              {earlier.map((e) => (
                <option key={e.key} value={e.key}>
                  {e.key} — {e.text[locale].slice(0, 60)}
                </option>
              ))}
            </Select>
          </Field>
          {leaf && ref ? (
            <>
              <Field id={`qco-${q.key}`} label={t("operator")}>
                <Select
                  value={leaf.op}
                  disabled={!draft}
                  onChange={(e) =>
                    onChange({
                      q: leaf.q,
                      op: e.target.value as ConditionOp,
                      value: defaultValue(ref, e.target.value as ConditionOp),
                    })
                  }
                >
                  {ops.map((o) => (
                    <option key={o} value={o}>
                      {tk(t, `ops.${o}`)}
                    </option>
                  ))}
                </Select>
              </Field>
              <ConditionValue
                leaf={leaf}
                ref_={ref}
                draft={draft}
                onChange={(v) => onChange({ ...leaf, value: v })}
              />
            </>
          ) : null}
        </div>
      )}
    </div>
  );
}

function ConditionValue({
  leaf,
  ref_,
  draft,
  onChange,
}: {
  leaf: Extract<Condition, { q: string }>;
  ref_: Question;
  draft: boolean;
  onChange: (v: unknown) => void;
}) {
  const t = useTranslations("Questionnaires");
  const locale = useLocale() as Loc;
  const options =
    ref_.type === "yes_no_na"
      ? YES_NO_NA.map((k) => ({ key: k, label: tk(t, k) }))
      : (ref_.options ?? []).map((o) => ({
          key: o.key,
          label: o.label[locale] || o.key,
        }));
  if (leaf.op === "answered")
    return (
      <Field id={`qcv-${ref_.key}`} label={t("value")}>
        <Select
          value={String(leaf.value)}
          disabled={!draft}
          onChange={(e) => onChange(e.target.value === "true")}
        >
          <option value="true">{t("isAnswered")}</option>
          <option value="false">{t("isNotAnswered")}</option>
        </Select>
      </Field>
    );
  if (ref_.type === "number")
    return (
      <Field id={`qcv-${ref_.key}`} label={t("value")}>
        <Input
          type="number"
          value={String(leaf.value ?? 0)}
          disabled={!draft}
          className="w-28"
          onChange={(e) => onChange(Number(e.target.value))}
        />
      </Field>
    );
  if (ref_.type === "short_text")
    return (
      <Field id={`qcv-${ref_.key}`} label={t("value")}>
        <Input
          value={String(leaf.value ?? "")}
          disabled={!draft}
          maxLength={500}
          onChange={(e) => onChange(e.target.value)}
        />
      </Field>
    );
  if (leaf.op === "in" || leaf.op === "not_in") {
    const current = Array.isArray(leaf.value) ? (leaf.value as string[]) : [];
    return (
      <div className="flex flex-wrap gap-2 pb-2">
        {options.map((o) => (
          <label key={o.key} className="flex items-center gap-1 text-sm">
            <input
              type="checkbox"
              disabled={!draft}
              checked={current.includes(o.key)}
              onChange={(e) =>
                onChange(
                  e.target.checked
                    ? [...current, o.key]
                    : current.filter((k) => k !== o.key),
                )
              }
            />
            {o.label}
          </label>
        ))}
      </div>
    );
  }
  return (
    <Field id={`qcv-${ref_.key}`} label={t("value")}>
      <Select
        value={String(leaf.value ?? "")}
        disabled={!draft}
        onChange={(e) => onChange(e.target.value)}
      >
        {options.map((o) => (
          <option key={o.key} value={o.key}>
            {o.label}
          </option>
        ))}
      </Select>
    </Field>
  );
}

function ControlsEditor({
  q,
  frameworks,
  draft,
  onChange,
}: {
  q: Question;
  frameworks: CatalogFramework[];
  draft: boolean;
  onChange: (c: Question["controls"]) => void;
}) {
  const t = useTranslations("Questionnaires");
  const locale = useLocale() as Loc;
  const [fw, setFw] = useState(frameworks[0]?.key ?? "");
  const [cid, setCid] = useState("");
  const controls = q.controls ?? [];
  const current = frameworks.find((f) => f.key === fw);
  const label = (c: CatalogFramework["controls"][number]) =>
    c.title && typeof c.title === "object"
      ? `${c.id} — ${c.title[locale]}`
      : c.id;
  return (
    <div className="flex flex-col gap-2">
      <p className="text-sm font-medium">{t("controls")}</p>
      <p className="text-xs text-muted-foreground">{t("controlsHelp")}</p>
      {controls.length ? (
        <ul className="flex flex-wrap gap-2" data-testid={`controls-${q.key}`}>
          {controls.map((c, i) => (
            <li key={`${c.framework}:${c.control_id}`}>
              <Badge variant="neutral">
                {c.framework} {c.control_id}
                {draft ? (
                  <button
                    type="button"
                    className="ml-1"
                    aria-label={t("removeControl")}
                    onClick={() => onChange(controls.filter((_, j) => j !== i))}
                  >
                    ×
                  </button>
                ) : null}
              </Badge>
            </li>
          ))}
        </ul>
      ) : null}
      {draft && frameworks.length ? (
        <div className="flex flex-wrap items-end gap-2">
          <Field id={`cf-${q.key}`} label={t("framework")}>
            <Select
              value={fw}
              onChange={(e) => {
                setFw(e.target.value);
                setCid("");
              }}
            >
              {frameworks.map((f) => (
                <option key={f.key} value={f.key}>
                  {f.name}
                </option>
              ))}
            </Select>
          </Field>
          <Field id={`cc-${q.key}`} label={t("control")}>
            <Select
              value={cid}
              onChange={(e) => setCid(e.target.value)}
              className="max-w-xs"
            >
              <option value="">—</option>
              {(current?.controls ?? []).map((c) => (
                <option key={c.id} value={c.id}>
                  {label(c)}
                </option>
              ))}
            </Select>
          </Field>
          <Button
            type="button"
            size="sm"
            variant="ghost"
            disabled={
              !cid ||
              controls.some(
                (c) => c.framework === fw && c.control_id === cid,
              ) ||
              controls.length >= 10
            }
            onClick={() =>
              onChange([...controls, { framework: fw, control_id: cid }])
            }
          >
            <Plus aria-hidden /> {t("addControl")}
          </Button>
        </div>
      ) : null}
    </div>
  );
}

/** What the client will see, in one language, with live conditions (nothing is saved). */
function Preview({ defn, lang }: { defn: Definition; lang: Loc }) {
  const t = useTranslations("Questionnaires");
  return (
    <Card data-testid="template-preview-pane">
      <CardHeader>
        <CardTitle>{defn.title[lang] || "—"}</CardTitle>
        {defn.description?.[lang] ? (
          <p className="whitespace-pre-wrap text-sm text-muted-foreground">
            {defn.description[lang]}
          </p>
        ) : null}
      </CardHeader>
      <CardContent className="flex flex-col gap-4">
        <p className="text-xs text-muted-foreground">{t("previewNote")}</p>
        {defn.sections.map((s) => (
          <section key={s.key} className="flex flex-col gap-2">
            <h3 className="font-semibold">{s.title[lang] || s.key}</h3>
            <ol className="flex list-decimal flex-col gap-1 pl-5 text-sm">
              {s.questions.map((q) => (
                <li key={q.key}>
                  {q.text[lang] || q.key}
                  {q.required ? (
                    <span className="text-destructive"> *</span>
                  ) : null}
                  <span className="text-xs text-muted-foreground">
                    {" "}
                    · {tk(t, `types.${q.type}`)}
                    {q.condition ? ` · ${t("conditional")}` : ""}
                  </span>
                  {q.options?.length ? (
                    <span className="block text-xs text-muted-foreground">
                      {q.options.map((o) => o.label[lang] || o.key).join(" / ")}
                    </span>
                  ) : null}
                </li>
              ))}
            </ol>
          </section>
        ))}
      </CardContent>
    </Card>
  );
}
