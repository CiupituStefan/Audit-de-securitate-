"use client";

import { useFormatter, useLocale, useTranslations } from "next-intl";
import { useRef, useState } from "react";
import { Download, Loader2 } from "lucide-react";
import { useRouter } from "@/i18n/navigation";
import { ApiError, apiFetch, apiUpload } from "@/lib/api";
import { controlTitle, type ImportResult, type OwnList, type OwnLists } from "@/lib/compliance";
import { tx } from "@/lib/technical";
import { FRAMEWORKS } from "@/lib/types";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select } from "@/components/ui/select";
import { Textarea } from "@/components/ui/textarea";
import { useAction } from "@/components/operations/use-action";
import { ActionForm } from "@/components/vuln/action-form";

const OTHER = "";
const EMPTY = { framework: "dora", key: "", name: "", version: "", language: "ro", content_class: "CLIENT_PROVIDED", publisher: "", source: "", licence: "", usage_rights: "", licence_attestation: "", complete: false, completeness_note: "" };
type About = typeof EMPTY;

/** A file is read twice: once to show what it contains, once to store it. The second time
 * the API reads and checks it again. */
function ImportForm({ orgId }: { orgId: string }) {
  const t = useTranslations("Compliance");
  const tf = useTranslations("Frameworks");
  const locale = useLocale();
  const router = useRouter();
  const input = useRef<HTMLInputElement>(null);
  const [about, setAbout] = useState<About>(EMPTY);
  const [seen, setSeen] = useState<ImportResult | null>(null);
  const [busy, setBusy] = useState<"check" | "import" | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [errors, setErrors] = useState<Record<string, string>>({});
  const licensed = about.content_class === "LICENSED";
  // Whatever is changed after the preview is not what was previewed.
  const set = (part: Partial<About>) => {
    setAbout((a) => ({ ...a, ...part }));
    setSeen(null);
  };

  async function send(dry: boolean) {
    const file = input.current?.files?.[0];
    if (!file) return setErrors({ file: t("fileRequired") });
    setBusy(dry ? "check" : "import");
    setError(null);
    setErrors({});
    const { key, ...rest } = about;
    const form = new FormData();
    form.append("file", file);
    form.append(
      "metadata",
      JSON.stringify({ ...rest, framework: about.framework || key.trim(), licence_attestation: licensed ? about.licence_attestation.trim() || null : null, completeness_note: about.completeness_note.trim() || null }),
    );
    form.append("dry_run", String(dry));
    try {
      const result = await apiUpload<ImportResult>(`/organizations/${orgId}/compliance/catalogs/import-file`, form, locale);
      setSeen(result);
      if (result.imported) {
        setAbout(EMPTY);
        if (input.current) input.current.value = "";
        router.refresh();
      }
    } catch (err) {
      setSeen(null);
      if (err instanceof ApiError) {
        setErrors(err.fields);
        setError(err.message);
      } else setError(t("retry"));
    } finally {
      setBusy(null);
    }
  }

  const text = (name: "name" | "version" | "publisher" | "source" | "licence", max: number, help?: string) => (
    <Field id={`list-${name}`} label={`${t(`about.${name}`)} *`} help={help} error={errors[name]}>
      <Input value={about[name]} maxLength={max} onChange={(e) => set({ [name]: e.target.value })} />
    </Field>
  );
  return (
    <form
      className="flex flex-col gap-4"
      data-testid="list-import"
      noValidate
      onSubmit={(e) => {
        e.preventDefault();
        void send(true);
      }}
    >
      <Field id="list-file" label={`${t("file")} *`} help={t("fileHelp")} error={errors.file}>
        <Input ref={input} type="file" accept=".csv,.json" className="py-1.5" onChange={() => setSeen(null)} />
      </Field>
      <div className="grid gap-4 sm:grid-cols-2">
        <Field id="list-framework" label={`${t("about.framework")} *`} error={about.framework ? errors.framework : null}>
          <Select value={about.framework} onChange={(e) => set({ framework: e.target.value })}>
            {FRAMEWORKS.map((f) => (
              <option key={f} value={f}>
                {tf(f)}
              </option>
            ))}
            <option value={OTHER}>{t("otherFramework")}</option>
          </Select>
        </Field>
        {about.framework === OTHER ? (
          <Field id="list-key" label={`${t("about.key")} *`} help={t("keyHelp")} error={errors.framework}>
            <Input value={about.key} maxLength={32} onChange={(e) => set({ key: e.target.value })} />
          </Field>
        ) : null}
        {text("name", 200)}
        {text("version", 40)}
        <Field id="list-language" label={t("about.language")} error={errors.language}>
          <Select value={about.language} onChange={(e) => set({ language: e.target.value })}>
            <option value="ro">{t("languages.ro")}</option>
            <option value="en">{t("languages.en")}</option>
          </Select>
        </Field>
        {text("publisher", 200)}
        {text("source", 500, t("sourceHelp"))}
        <Field id="list-class" label={t("about.content_class")} error={errors.content_class}>
          <Select value={about.content_class} onChange={(e) => set({ content_class: e.target.value })}>
            <option value="CLIENT_PROVIDED">{t("classes.CLIENT_PROVIDED")}</option>
            <option value="LICENSED">{t("classes.LICENSED")}</option>
          </Select>
        </Field>
        {text("licence", 200)}
      </div>
      <Field id="list-rights" label={`${t("about.usage_rights")} *`} help={t("rightsHelp")} error={errors.usage_rights}>
        <Textarea value={about.usage_rights} maxLength={4000} className="min-h-16" onChange={(e) => set({ usage_rights: e.target.value })} />
      </Field>
      {licensed ? (
        <Field id="list-attestation" label={`${t("about.licence_attestation")} *`} help={t("attestationHelp")} error={errors.licence_attestation}>
          <Textarea value={about.licence_attestation} maxLength={2000} className="min-h-16" onChange={(e) => set({ licence_attestation: e.target.value })} />
        </Field>
      ) : null}
      <Label className="flex items-center gap-2 font-normal">
        <input type="checkbox" className="size-4" checked={about.complete} onChange={(e) => set({ complete: e.target.checked })} />
        {t("about.complete")}
      </Label>
      <Field id="list-note" label={t("about.completeness_note")} error={errors.completeness_note}>
        <Textarea value={about.completeness_note} maxLength={2000} className="min-h-12" onChange={(e) => set({ completeness_note: e.target.value })} />
      </Field>
      {error ? <Alert variant="error">{error}</Alert> : null}
      <div className="flex flex-wrap gap-2">
        <Button type="submit" variant="outline" disabled={busy !== null}>
          {busy === "check" ? <Loader2 className="animate-spin" aria-hidden /> : null}
          {t("check")}
        </Button>
        <Button type="button" disabled={busy !== null || !seen || seen.imported || seen.errors.length > 0} onClick={() => void send(false)} data-testid="list-import-submit">
          {busy === "import" ? <Loader2 className="animate-spin" aria-hidden /> : null}
          {t("import")}
        </Button>
      </div>
      {seen ? <Preview data={seen} /> : null}
    </form>
  );
}

export function Preview({ data }: { data: ImportResult }) {
  const t = useTranslations("Compliance");
  const locale = useLocale();
  if (data.imported) return <Alert variant="success">{data.created ? t("imported") : t("alreadyThere")}</Alert>;
  if (data.errors.length > 0)
    return (
      <div className="flex flex-col gap-2 text-sm" data-testid="list-errors">
        <Alert variant="error">{t("fileRefused")}</Alert>
        <ul className="flex flex-col gap-1">
          {data.errors.map((e, i) => (
            <li key={i} className="break-words">
              {e.row > 0 ? <strong>{t("row", { row: e.row })}: </strong> : null}
              {tx(t, `fileErrors.${e.code}`, e.code)}
              {e.detail ? <> ({e.detail})</> : null}
            </li>
          ))}
        </ul>
      </div>
    );
  return (
    <div className="flex flex-col gap-2 rounded-md border p-3 text-sm" data-testid="list-preview">
      <p className="font-medium">{t("previewTitle", { controls: data.controls, headings: data.headings })}</p>
      {data.changes ? (
        <p>{t("changes", { version: data.changes.version, revision: data.changes.revision, added: data.changes.added, removed: data.changes.removed, changed: data.changes.changed })}</p>
      ) : null}
      <ul className="flex flex-col gap-1">
        {data.sample.map((c) => (
          <li key={c.control_id} className="break-words">
            {c.kind === "INFORMATIVE" ? <strong>{controlTitle({ id: c.control_id, title: c.title }, locale)}</strong> : controlTitle({ id: c.control_id, title: c.title }, locale)}
          </li>
        ))}
      </ul>
      {data.controls + data.headings > data.sample.length ? <p className="text-xs text-muted-foreground">{t("andMore", { count: data.controls + data.headings - data.sample.length })}</p> : null}
      <p className="text-xs text-muted-foreground break-all">SHA-256 {data.sha256}</p>
    </div>
  );
}

const STATUS_VARIANT: Record<string, "success" | "warning" | "danger"> = { VERIFIED: "success", UNVERIFIED: "warning", REJECTED: "danger" };

function ListCard({ data, list }: { data: OwnLists; list: OwnList }) {
  const t = useTranslations("Compliance");
  const tf = useTranslations("Frameworks");
  const locale = useLocale();
  const format = useFormatter();
  const { busy, error, run } = useAction();
  const [audit, setAudit] = useState("");
  const base = `/organizations/${data.organization.id}/compliance/catalogs/${list.id}`;
  const open = data.running_audits.filter((a) => !list.offers.some((o) => o.audit.id === a.id));
  const rows: [string, string][] = [
    [t("about.framework"), tx(tf, list.framework, list.framework)],
    [t("about.publisher"), list.publisher],
    [t("about.source"), list.source],
    [t("about.licence"), `${list.licence} · ${tx(t, `classes.${list.content_class}`, list.content_class)}`],
    [t("about.usage_rights"), list.usage_rights],
    [t("completenessLabel"), [tx(t, `completeness.${list.completeness}`, list.completeness), list.completeness_note].filter(Boolean).join(" — ")],
    [t("usedBy"), t("auditCount", { count: list.audits })],
  ];
  return (
    <Card data-testid={`list-${list.framework}-r${list.revision}`}>
      <CardHeader>
        <CardTitle className="flex flex-wrap items-center gap-2">
          <span className="break-words">
            {list.name} · {list.version} (r{list.revision})
          </span>
          <Badge variant={STATUS_VARIANT[list.status] ?? "neutral"} data-testid="list-status">
            {tx(t, `reviews.${list.status}`, list.status)}
          </Badge>
          {list.newest ? <Badge variant="info">{t("newest")}</Badge> : null}
        </CardTitle>
      </CardHeader>
      <CardContent className="flex flex-col gap-4 text-sm">
        <p className="text-muted-foreground">
          {t("controlCount", { count: list.controls })} · {t("importedOn", { date: format.dateTime(new Date(list.imported_at), { dateStyle: "medium" }) })}
        </p>
        <dl className="grid gap-x-4 gap-y-2 sm:grid-cols-[12rem_1fr]">
          {rows.map(([k, v]) => (
            <div key={k} className="contents">
              <dt className="text-muted-foreground">{k}</dt>
              <dd className="whitespace-pre-wrap break-words">{v}</dd>
            </div>
          ))}
        </dl>
        {error ? <Alert variant="error">{error}</Alert> : null}
        {data.kind === "client" ? (
          <section className="flex flex-col gap-2" aria-label={t("offersTitle")} data-testid="list-offers">
            <h3 className="font-medium">{t("offersTitle")}</h3>
            {list.offers.length === 0 ? <p className="text-muted-foreground">{t("noOffers")}</p> : null}
            <ul className="flex flex-col gap-2">
              {list.offers.map((o) => (
                <li key={o.id} className="flex flex-wrap items-center gap-2">
                  {o.audit.reference} · {o.audit.title} · {o.audit.provider}
                  {o.in_use ? (
                    <Badge variant="info">{t("inUse")}</Badge>
                  ) : data.offer ? (
                    <Button
                      size="sm"
                      variant="outline"
                      disabled={busy !== null}
                      onClick={() => void run("withdraw", () => apiFetch(`${base}/offers/${o.id}/withdraw`, { method: "POST", locale, body: {} }))}
                    >
                      {t("withdraw", { audit: o.audit.reference })}
                    </Button>
                  ) : null}
                </li>
              ))}
            </ul>
            {data.offer && list.status !== "REJECTED" && open.length > 0 ? (
              <div className="flex flex-wrap items-end gap-2">
                <Field id={`offer-${list.id}`} label={t("offerTo")}>
                  <Select value={audit} onChange={(e) => setAudit(e.target.value)}>
                    <option value="">{t("chooseAudit")}</option>
                    {open.map((a) => (
                      <option key={a.id} value={a.id}>
                        {a.reference} · {a.title} · {a.provider}
                      </option>
                    ))}
                  </Select>
                </Field>
                <Button
                  disabled={busy !== null || !audit}
                  onClick={() => void run("offer", () => apiFetch(`${base}/offers`, { method: "POST", locale, body: { audit_id: audit } })).then((ok) => ok && setAudit(""))}
                >
                  {t("offer")}
                </Button>
              </div>
            ) : null}
          </section>
        ) : null}
        {data.manage ? (
          <>
            <a className="inline-flex items-center gap-1 self-start text-primary underline underline-offset-2 hover:no-underline" href={`/api/v1${base}/export`}>
              <Download className="size-4" aria-hidden /> {t("export")}
            </a>
            <details className="rounded-md border p-3">
              <summary className="cursor-pointer font-medium">{t("reviewTitle")}</summary>
              <div className="mt-3 flex flex-col gap-3">
                <p className="text-muted-foreground">{t("reviewHelp")}</p>
                <ActionForm
                  key={list.status}
                  path={`/compliance/catalogs/${list.id}/review`}
                  testId="list-review"
                  submitLabel={t("saveReview")}
                  fields={[
                    { name: "status", label: t("reviewStatus"), kind: "select", options: ["VERIFIED", "UNVERIFIED", "REJECTED"].map((s) => ({ value: s, label: tx(t, `reviews.${s}`, s) })) },
                    { name: "note", label: t("reviewNote"), kind: "textarea", required: true, maxLength: 2000 },
                  ]}
                />
              </div>
            </details>
          </>
        ) : null}
      </CardContent>
    </Card>
  );
}

export function OwnListsView({ data }: { data: OwnLists }) {
  const t = useTranslations("Compliance");
  return (
    <div className="flex flex-col gap-6">
      <Alert variant="info">{data.kind === "client" ? t("ownNoticeClient") : t("ownNoticeFirm")}</Alert>
      {data.lists.length === 0 ? (
        <p className="rounded-md border border-dashed p-6 text-center text-sm text-muted-foreground" data-testid="lists-empty">
          {t("noLists")}
        </p>
      ) : (
        data.lists.map((l) => <ListCard key={l.id} data={data} list={l} />)
      )}
      {data.manage ? (
        <Card>
          <CardHeader>
            <CardTitle>{t("importTitle")}</CardTitle>
          </CardHeader>
          <CardContent className="flex flex-col gap-4">
            <p className="text-sm text-muted-foreground">{t("importHelp")}</p>
            <pre className="overflow-x-auto rounded-md border bg-muted/30 p-3 text-xs" tabIndex={0} aria-label={t("example")}>
              {"control_id,title,description,parent,kind\nG,Governance,,,heading\nG.1,ICT risk framework,…,G,requirement"}
            </pre>
            <ImportForm orgId={data.organization.id} />
          </CardContent>
        </Card>
      ) : null}
    </div>
  );
}
