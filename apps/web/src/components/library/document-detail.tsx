"use client";

import { useFormatter, useLocale, useTranslations } from "next-intl";
import { useState } from "react";
import { Ban, Check, Download, Loader2, Lock, Share2, Upload, X } from "lucide-react";
import { apiFetch, apiUpload } from "@/lib/api";
import {
  CLASSIFICATIONS,
  DOC_TRANSITIONS,
  DOC_TYPES,
  NOTE_MIN,
  SHARE_VARIANT,
  TITLE_MAX,
  TITLE_MIN,
  cleanTags,
  needsApproval,
  sizeLabel,
  tagsError,
  type AuditOption,
  type Classification,
  type DocStatus,
  type DocType,
  type HistoryEntry,
  type LibraryDocumentDetail,
  type ShareSummary,
} from "@/lib/library";
import type { UserRef } from "@/lib/types";
import { DisposedMark } from "@/components/retention/marks";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Select } from "@/components/ui/select";
import { Textarea } from "@/components/ui/textarea";
import { useAction } from "@/components/operations/use-action";
import { DateBadge, tk } from "./document-library";

/** One library document: metadata, immutable versions, sharing with audits, history. */
export function DocumentDetail({
  doc,
  audits,
  people,
  history,
  today,
}: {
  doc: LibraryDocumentDetail;
  audits: AuditOption[];
  people: UserRef[];
  history: HistoryEntry[];
  today: string;
}) {
  const t = useTranslations("Documents");
  return (
    <div className="flex flex-col gap-6">
      <div className="flex flex-wrap items-center gap-2">
        <Badge variant={doc.status === "ACTIVE" ? "success" : doc.status === "DRAFT" ? "warning" : "neutral"} data-testid="doc-status">
          {tk(t, `statuses.${doc.status}`)}
        </Badge>
        <Badge variant={doc.classification === "restricted" ? "danger" : "neutral"}>
          {doc.classification === "restricted" ? <Lock className="size-3" aria-hidden /> : null}
          {tk(t, `classifications.${doc.classification}`)}
        </Badge>
        <Badge variant="neutral">{tk(t, `types.${doc.doc_type}`)}</Badge>
        {doc.status === "ACTIVE" ? <DateBadge day={doc.review_date} today={today} kind="review" /> : null}
        {doc.status === "ACTIVE" ? <DateBadge day={doc.expiry_date} today={today} kind="expiry" /> : null}
      </div>
      {doc.classification === "restricted" ? <Alert variant="info">{t("restrictedNotice")}</Alert> : null}
      <StatusActions doc={doc} />
      <Versions doc={doc} />
      <Shares doc={doc} audits={audits} />
      {doc.can_edit ? <EditForm doc={doc} people={people} /> : null}
      <History history={history} />
    </div>
  );
}

function StatusActions({ doc }: { doc: LibraryDocumentDetail }) {
  const t = useTranslations("Documents");
  const locale = useLocale();
  const { busy, error, run } = useAction();
  const next = DOC_TRANSITIONS[doc.status];
  return (
    <div className="flex flex-col gap-2">
      {error ? <Alert variant="error">{error}</Alert> : null}
      <div className="flex flex-wrap gap-2">
        {next.map((s: DocStatus) => (
          <Button
            key={s}
            size="sm"
            variant={s === "ARCHIVED" ? "outline" : "default"}
            disabled={busy !== null || (s === "ACTIVE" && !doc.current_version)}
            data-testid={`doc-to-${s}`}
            onClick={() => {
              if (s === "ARCHIVED" && !window.confirm(t("archiveConfirm"))) return;
              void run(s, () =>
                apiFetch(`/library/documents/${doc.id}/status`, { method: "POST", locale, body: { version: doc.version, status: s } }),
              );
            }}
          >
            {busy === s ? <Loader2 className="animate-spin" aria-hidden /> : null}
            {tk(t, `toStatus.${s}`)}
          </Button>
        ))}
      </div>
      {doc.status === "DRAFT" && !doc.current_version ? <p className="text-xs text-muted-foreground">{t("activateHint")}</p> : null}
    </div>
  );
}

function Versions({ doc }: { doc: LibraryDocumentDetail }) {
  const t = useTranslations("Documents");
  const locale = useLocale();
  const format = useFormatter();
  const { busy, error, run } = useAction();
  const [note, setNote] = useState("");
  const [localError, setLocalError] = useState<string | null>(null);
  return (
    <Card>
      <CardHeader>
        <CardTitle>{t("versions")}</CardTitle>
      </CardHeader>
      <CardContent className="flex flex-col gap-3">
        <p className="text-xs text-muted-foreground">{t("versionsNotice")}</p>
        {doc.versions.length === 0 ? (
          <p className="text-sm text-muted-foreground">{t("noVersion")}</p>
        ) : (
          <ul className="flex flex-col gap-2 text-sm" data-testid="doc-versions">
            {doc.versions.map((v) => (
              <li key={v.id} className="flex flex-wrap items-center gap-2 rounded-md border p-2">
                <span className="font-medium">v{v.number}</span>
                <span className="break-all">{v.filename}</span>
                <span className="text-xs text-muted-foreground">{sizeLabel(v.size_bytes)}</span>
                <Badge variant={v.scan_status === "clean" ? "success" : v.scan_status === "infected" ? "danger" : "warning"}>
                  {tk(t, `scan.${v.scan_status}`)}
                </Badge>
                <span className="text-xs text-muted-foreground">
                  {v.uploaded_by?.full_name ?? "—"} · {format.dateTime(new Date(v.uploaded_at), { dateStyle: "medium", timeStyle: "short" })}
                </span>
                <code className="w-full truncate text-[11px] text-muted-foreground" title={v.sha256}>
                  SHA-256 {v.sha256}
                </code>
                {v.note ? <p className="w-full text-xs break-words">{v.note}</p> : null}
                {v.disposed_at ? (
                  <DisposedMark at={v.disposed_at} />
                ) : v.scan_status === "clean" ? (
                  <a className="inline-flex items-center gap-1 text-xs underline-offset-4 hover:underline" href={`/api/v1/library/documents/${doc.id}/versions/${v.id}/download`}>
                    <Download className="size-3" aria-hidden /> {t("download")}
                  </a>
                ) : null}
              </li>
            ))}
          </ul>
        )}
        {error || localError ? <Alert variant="error">{error ?? localError}</Alert> : null}
        {doc.can_edit ? (
          <form
            className="flex flex-col gap-2"
            onSubmit={(e) => {
              e.preventDefault();
              const formEl = e.currentTarget;
              const input = formEl.elements.namedItem("file") as HTMLInputElement | null;
              const file = input?.files?.[0];
              if (!file) return setLocalError(t("errors.file"));
              setLocalError(null);
              const form = new FormData();
              form.append("file", file);
              if (note.trim()) form.append("note", note.trim());
              form.append("version", String(doc.version));
              void run("upload", async () => {
                await apiUpload(`/library/documents/${doc.id}/versions`, form, locale);
                formEl.reset();
                setNote("");
              });
            }}
          >
            <Field id="doc-file" label={t("uploadVersion")} help={t("uploadHelp")}>
              <Input type="file" name="file" required data-testid="doc-file" />
            </Field>
            <Field id="doc-vnote" label={t("versionNote")}>
              <Input value={note} onChange={(e) => setNote(e.target.value)} maxLength={2000} />
            </Field>
            <Button type="submit" size="sm" className="self-start" disabled={busy !== null} data-testid="doc-upload">
              {busy === "upload" ? <Loader2 className="animate-spin" aria-hidden /> : <Upload aria-hidden />}
              {t("uploadVersion")}
            </Button>
          </form>
        ) : null}
      </CardContent>
    </Card>
  );
}

function Shares({ doc, audits }: { doc: LibraryDocumentDetail; audits: AuditOption[] }) {
  const t = useTranslations("Documents");
  const locale = useLocale();
  const { busy, error, run } = useAction();
  const clean = doc.versions.filter((v) => v.scan_status === "clean" && !v.disposed_at);
  // Chosen values fall back to the first option: the lists change after a refresh
  // (e.g. the first clean version arrives) without remounting this component.
  const [auditChoice, setAudit] = useState("");
  const [versionChoice, setVersion] = useState("");
  const audit = audits.some((a) => a.id === auditChoice) ? auditChoice : (audits[0]?.id ?? "");
  const version = clean.some((v) => v.id === versionChoice) ? versionChoice : (clean[0]?.id ?? "");
  const [note, setNote] = useState("");
  const canShare = doc.can_share && doc.status === "ACTIVE" && clean.length > 0 && audits.length > 0;
  return (
    <Card>
      <CardHeader>
        <CardTitle>{t("shares")}</CardTitle>
      </CardHeader>
      <CardContent className="flex flex-col gap-3">
        <p className="text-xs text-muted-foreground">{t("sharesNotice")}</p>
        {doc.shares.length === 0 ? (
          <p className="text-sm text-muted-foreground">{t("noShares")}</p>
        ) : (
          <ul className="flex flex-col gap-2" data-testid="doc-shares">
            {doc.shares.map((s) => (
              <ShareRow key={s.id} s={s} />
            ))}
          </ul>
        )}
        {error ? <Alert variant="error">{error}</Alert> : null}
        {canShare ? (
          <form
            className="grid gap-2 sm:grid-cols-3"
            onSubmit={(e) => {
              e.preventDefault();
              void run("share", () =>
                apiFetch(`/library/documents/${doc.id}/shares`, {
                  method: "POST",
                  locale,
                  body: { audit_id: audit, version_id: version, note: note.trim() || null },
                }),
              );
            }}
          >
            <Field id="share-audit" label={t("audit")}>
              <Select value={audit} onChange={(e) => setAudit(e.target.value)} data-testid="share-audit">
                {audits.map((a) => (
                  <option key={a.id} value={a.id}>
                    {a.reference} · {a.title}
                  </option>
                ))}
              </Select>
            </Field>
            <Field id="share-version" label={t("version")}>
              <Select value={version} onChange={(e) => setVersion(e.target.value)}>
                {clean.map((v) => (
                  <option key={v.id} value={v.id}>
                    v{v.number} · {v.filename}
                  </option>
                ))}
              </Select>
            </Field>
            <Field id="share-note" label={t("shareNote")}>
              <Input value={note} onChange={(e) => setNote(e.target.value)} maxLength={4000} />
            </Field>
            {needsApproval(doc.classification) ? <p className="text-xs text-warning sm:col-span-3">{t("needsApproval")}</p> : null}
            <Button type="submit" size="sm" className="self-start" disabled={busy !== null || !audit || !version} data-testid="share-submit">
              {busy === "share" ? <Loader2 className="animate-spin" aria-hidden /> : <Share2 aria-hidden />}
              {t("share")}
            </Button>
          </form>
        ) : doc.can_share ? (
          <p className="text-xs text-muted-foreground">{t("shareUnavailable")}</p>
        ) : (
          <p className="text-xs text-muted-foreground">{t("shareNotAllowed")}</p>
        )}
      </CardContent>
    </Card>
  );
}

function ShareRow({ s }: { s: ShareSummary }) {
  const t = useTranslations("Documents");
  const locale = useLocale();
  const format = useFormatter();
  const { busy, error, run } = useAction();
  const [note, setNote] = useState("");
  const [localError, setLocalError] = useState<string | null>(null);
  const needNote = (kind: string) => {
    if (note.trim().length < NOTE_MIN) {
      setLocalError(tk(t, `errors.${kind}`));
      return false;
    }
    setLocalError(null);
    return true;
  };
  return (
    <li className="rounded-md border p-2 text-sm" data-testid={`share-${s.audit_reference}`}>
      <div className="flex flex-wrap items-center gap-2">
        <span className="font-medium">{s.audit_reference}</span>
        <span>v{s.version_number}</span>
        <Badge variant={SHARE_VARIANT[s.status]}>{tk(t, `shareStatuses.${s.status}`)}</Badge>
        <span className="text-xs text-muted-foreground">
          {tk(t, `origins.${s.origin}`)} · {s.requested_by?.full_name ?? "—"} ·{" "}
          {format.dateTime(new Date(s.requested_at), { dateStyle: "medium" })}
        </span>
      </div>
      {s.decision_note ? <p className="mt-1 text-xs break-words">{t("decisionNote", { note: s.decision_note })}</p> : null}
      {s.revoke_note ? <p className="mt-1 text-xs break-words">{t("revokeNote", { note: s.revoke_note })}</p> : null}
      {error || localError ? <Alert variant="error">{error ?? localError}</Alert> : null}
      {s.can_decide || s.can_revoke ? (
        <div className="mt-2 flex flex-wrap items-end gap-2">
          <Field id={`share-n-${s.id}`} label={t("note")}>
            <Input value={note} onChange={(e) => setNote(e.target.value)} maxLength={4000} data-testid={`share-note-${s.id}`} />
          </Field>
          {s.can_decide ? (
            <>
              <Button
                size="sm"
                disabled={busy !== null}
                data-testid="share-approve"
                onClick={() =>
                  void run("approve", () =>
                    apiFetch(`/library/shares/${s.id}/decision`, { method: "POST", locale, body: { decision: "approve", note: note.trim() || null } }),
                  )
                }
              >
                <Check aria-hidden /> {t("approve")}
              </Button>
              <Button
                size="sm"
                variant="outline"
                disabled={busy !== null}
                data-testid="share-reject"
                onClick={() => {
                  if (!needNote("rejectNote")) return;
                  void run("reject", () =>
                    apiFetch(`/library/shares/${s.id}/decision`, { method: "POST", locale, body: { decision: "reject", note: note.trim() } }),
                  );
                }}
              >
                <X aria-hidden /> {t("reject")}
              </Button>
            </>
          ) : null}
          {s.can_revoke ? (
            <Button
              size="sm"
              variant="outline"
              disabled={busy !== null}
              data-testid="share-revoke"
              onClick={() => {
                if (!needNote("revokeNote")) return;
                void run("revoke", () =>
                  apiFetch(`/library/shares/${s.id}/revoke`, { method: "POST", locale, body: { version: s.version, note: note.trim() } }),
                );
              }}
            >
              <Ban aria-hidden /> {t("revoke")}
            </Button>
          ) : null}
        </div>
      ) : null}
    </li>
  );
}

function EditForm({ doc, people }: { doc: LibraryDocumentDetail; people: UserRef[] }) {
  const t = useTranslations("Documents");
  const locale = useLocale();
  const { busy, error, fields, run } = useAction();
  const [title, setTitle] = useState(doc.title);
  const [description, setDescription] = useState(doc.description ?? "");
  const [docType, setDocType] = useState<DocType>(doc.doc_type);
  const [classification, setClassification] = useState<Classification>(doc.classification);
  const [owner, setOwner] = useState(doc.owner?.id ?? "");
  const [tags, setTags] = useState(doc.tags.join(", "));
  const [reviewDate, setReviewDate] = useState(doc.review_date ?? "");
  const [expiryDate, setExpiryDate] = useState(doc.expiry_date ?? "");
  const [localError, setLocalError] = useState<string | null>(null);
  const owners = people.some((p) => p.id === doc.owner?.id) || !doc.owner ? people : [doc.owner, ...people];
  return (
    <Card>
      <CardHeader>
        <CardTitle>{t("edit")}</CardTitle>
      </CardHeader>
      <CardContent>
        <form
          className="grid gap-3 sm:grid-cols-2"
          noValidate
          onSubmit={(e) => {
            e.preventDefault();
            const clean = title.trim();
            if (clean.length < TITLE_MIN || clean.length > TITLE_MAX) return setLocalError(t("errors.title"));
            const tagList = cleanTags(tags);
            const tagErr = tagsError(tagList);
            if (tagErr) return setLocalError(tk(t, `errors.tags.${tagErr}`));
            if (reviewDate && expiryDate && reviewDate > expiryDate) return setLocalError(t("errors.reviewAfterExpiry"));
            setLocalError(null);
            void run("save", () =>
              apiFetch(`/library/documents/${doc.id}`, {
                method: "PATCH",
                locale,
                body: {
                  version: doc.version,
                  title: clean,
                  description: description.trim() || null,
                  doc_type: docType,
                  classification,
                  tags: tagList,
                  review_date: reviewDate || null,
                  expiry_date: expiryDate || null,
                  ...(owner && owner !== doc.owner?.id ? { owner_user_id: owner } : {}),
                },
              }),
            );
          }}
        >
          {error || localError ? (
            <div className="sm:col-span-2">
              <Alert variant="error">{error ?? localError}</Alert>
            </div>
          ) : null}
          <Field id="ed-title" label={t("title")} error={fields.title}>
            <Input value={title} onChange={(e) => setTitle(e.target.value)} maxLength={TITLE_MAX} data-testid="edit-title" />
          </Field>
          <Field id="ed-type" label={t("type")}>
            <Select value={docType} onChange={(e) => setDocType(e.target.value as DocType)}>
              {DOC_TYPES.map((x) => (
                <option key={x} value={x}>
                  {tk(t, `types.${x}`)}
                </option>
              ))}
            </Select>
          </Field>
          <Field id="ed-class" label={t("classification")}>
            <Select value={classification} onChange={(e) => setClassification(e.target.value as Classification)}>
              {CLASSIFICATIONS.map((x) => (
                <option key={x} value={x}>
                  {tk(t, `classifications.${x}`)}
                </option>
              ))}
            </Select>
          </Field>
          {owners.length > 0 ? (
            <Field id="ed-owner" label={t("owner")}>
              <Select value={owner} onChange={(e) => setOwner(e.target.value)}>
                {owners.map((p) => (
                  <option key={p.id} value={p.id}>
                    {p.full_name}
                  </option>
                ))}
              </Select>
            </Field>
          ) : null}
          <Field id="ed-tags" label={t("tags")} help={t("tagsHelp")}>
            <Input value={tags} onChange={(e) => setTags(e.target.value)} maxLength={500} />
          </Field>
          <Field id="ed-review" label={t("reviewDate")}>
            <Input type="date" value={reviewDate} onChange={(e) => setReviewDate(e.target.value)} />
          </Field>
          <Field id="ed-expiry" label={t("expiryDate")}>
            <Input type="date" value={expiryDate} onChange={(e) => setExpiryDate(e.target.value)} />
          </Field>
          <div className="sm:col-span-2">
            <Field id="ed-desc" label={t("description")}>
              <Textarea value={description} onChange={(e) => setDescription(e.target.value)} maxLength={4000} rows={3} />
            </Field>
          </div>
          <Button type="submit" size="sm" className="self-start" disabled={busy !== null} data-testid="edit-save">
            {busy ? <Loader2 className="animate-spin" aria-hidden /> : null}
            {t("save")}
          </Button>
        </form>
      </CardContent>
    </Card>
  );
}

function History({ history }: { history: HistoryEntry[] }) {
  const t = useTranslations("Documents");
  const format = useFormatter();
  if (history.length === 0) return null;
  return (
    <Card>
      <CardHeader>
        <CardTitle>{t("history")}</CardTitle>
      </CardHeader>
      <CardContent>
        <ol className="flex flex-col gap-1 text-xs" data-testid="doc-history">
          {history.map((h) => (
            <li key={h.id}>
              <span className="text-muted-foreground">{format.dateTime(new Date(h.created_at), { dateStyle: "medium", timeStyle: "short" })}</span> ·{" "}
              {t.has(`actions.${h.action}` as Parameters<typeof t>[0]) ? tk(t, `actions.${h.action}`) : h.action} · {h.actor?.full_name ?? "—"}
            </li>
          ))}
        </ol>
      </CardContent>
    </Card>
  );
}
