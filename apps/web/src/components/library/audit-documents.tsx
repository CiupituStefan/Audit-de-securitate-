"use client";

import { useFormatter, useLocale, useTranslations } from "next-intl";
import { useState } from "react";
import { Download, Link2, Loader2, Lock, Trash2 } from "lucide-react";
import { apiFetch } from "@/lib/api";
import {
  NOTE_MIN,
  REVIEW_STATUSES,
  REVIEW_VARIANT,
  SHARE_VARIANT,
  reviewNeedsNote,
  sizeLabel,
  type LinkKind,
  type ReviewStatus,
  type SharedDocument,
} from "@/lib/library";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Select } from "@/components/ui/select";
import { Textarea } from "@/components/ui/textarea";
import { useAction } from "@/components/operations/use-action";
import { tk } from "./document-library";

export interface LinkTargets {
  findings: { id: string; label: string }[];
  vulnerabilities: { id: string; label: string }[];
  risks: { id: string; label: string }[];
  frameworks: string[];
}

/** Documents of the client's library shared with this audit. Reviews and links inform the
 * team: they never set a compliance status, a risk level, a finding or the verdict. */
export function AuditDocuments({
  auditId,
  documents,
  clientView,
  canReview,
  canLinkRisks,
  targets,
}: {
  auditId: string;
  documents: SharedDocument[];
  clientView: boolean;
  canReview: boolean;
  canLinkRisks: boolean;
  targets: LinkTargets;
}) {
  const t = useTranslations("Documents");
  return (
    <div className="flex flex-col gap-4">
      <Alert variant="info">{clientView ? t("auditClientNotice") : t("auditNotice")}</Alert>
      {documents.length === 0 ? (
        <p className="rounded-md border border-dashed p-6 text-center text-sm text-muted-foreground" data-testid="audit-docs-empty">
          {clientView ? t("auditEmptyClient") : t("auditEmpty")}
        </p>
      ) : (
        <ul className="flex flex-col gap-3" data-testid="audit-docs">
          {documents.map((d) => (
            <SharedRow key={d.id} auditId={auditId} d={d} clientView={clientView} canReview={canReview} canLinkRisks={canLinkRisks} targets={targets} />
          ))}
        </ul>
      )}
    </div>
  );
}

function SharedRow({
  auditId,
  d,
  clientView,
  canReview,
  canLinkRisks,
  targets,
}: {
  auditId: string;
  d: SharedDocument;
  clientView: boolean;
  canReview: boolean;
  canLinkRisks: boolean;
  targets: LinkTargets;
}) {
  const t = useTranslations("Documents");
  const format = useFormatter();
  const active = d.status === "ACTIVE";
  const base = `/audits/${auditId}/documents/${d.id}`;
  return (
    <li className="rounded-lg border bg-card p-4" data-testid={`audit-doc-${d.reference}`}>
      <div className="flex flex-wrap items-center gap-2">
        <span className="font-medium break-words">
          {d.reference} · {d.title}
        </span>
        <Badge variant={SHARE_VARIANT[d.status]}>{tk(t, `shareStatuses.${d.status}`)}</Badge>
        <Badge variant={d.classification === "restricted" ? "danger" : "neutral"}>
          {d.classification === "restricted" ? <Lock className="size-3" aria-hidden /> : null}
          {tk(t, `classifications.${d.classification}`)}
        </Badge>
        {d.expired ? <Badge variant="danger">{t("expired")}</Badge> : null}
        {d.latest_review ? (
          <Badge variant={REVIEW_VARIANT[d.latest_review.status]} data-testid="latest-review">
            {tk(t, `reviews.${d.latest_review.status}`)}
          </Badge>
        ) : (
          <Badge variant="warning">{t("notReviewed")}</Badge>
        )}
      </div>
      <p className="mt-1 text-xs text-muted-foreground">
        {tk(t, `types.${d.doc_type}`)} · v{d.version.number} · {d.version.filename} · {sizeLabel(d.version.size_bytes)} ·{" "}
        {d.shared_at ? format.dateTime(new Date(d.shared_at), { dateStyle: "medium" }) : "—"} · {tk(t, `origins.${d.origin}`)}
      </p>
      <code className="block truncate text-[11px] text-muted-foreground" title={d.version.sha256}>
        SHA-256 {d.version.sha256}
      </code>
      {d.revoke_note ? <p className="mt-1 text-xs break-words">{t("revokeNote", { note: d.revoke_note })}</p> : null}
      {d.can_download ? (
        <a className="mt-1 inline-flex items-center gap-1 text-xs underline-offset-4 hover:underline" href={`/api/v1${base}/download`} data-testid="audit-doc-download">
          <Download className="size-3" aria-hidden /> {t("download")}
        </a>
      ) : !clientView && active ? (
        <p className="mt-1 text-xs text-muted-foreground">{t("downloadRestricted")}</p>
      ) : null}
      {d.reviews.length > 0 ? (
        <ul className="mt-2 flex flex-col gap-1 text-xs">
          {d.reviews.map((r) => (
            <li key={r.id} className="break-words">
              <Badge variant={REVIEW_VARIANT[r.status]}>{tk(t, `reviews.${r.status}`)}</Badge>{" "}
              {format.dateTime(new Date(r.reviewed_at), { dateStyle: "medium" })}
              {r.reviewed_by ? ` · ${r.reviewed_by.full_name}` : ""}
              {r.note ? ` · ${r.note}` : ""}
              {r.internal_note ? <span className="text-muted-foreground"> · {t("internalNoteShort", { note: r.internal_note })}</span> : null}
            </li>
          ))}
        </ul>
      ) : null}
      {!clientView && (d.links.length > 0 || d.risk_sources.length > 0) ? (
        <ul className="mt-2 flex flex-col gap-1 text-xs" data-testid="audit-doc-links">
          {[...d.links, ...d.risk_sources].map((l) => (
            <LinkRow key={l.id} base={base} id={l.id} kind={l.kind} label={l.label} removable={canReview && active && l.kind !== "risk"} />
          ))}
        </ul>
      ) : null}
      {!clientView && canReview && active ? (
        <div className="mt-3 grid gap-3 border-t pt-3 md:grid-cols-2">
          <ReviewForm base={base} />
          <LinkForm base={base} targets={targets} canLinkRisks={canLinkRisks} />
        </div>
      ) : null}
    </li>
  );
}

function LinkRow({ base, id, kind, label, removable }: { base: string; id: string; kind: LinkKind; label: string; removable: boolean }) {
  const t = useTranslations("Documents");
  const locale = useLocale();
  const { busy, error, run } = useAction();
  return (
    <li className="flex flex-wrap items-center gap-2">
      <Link2 className="size-3" aria-hidden />
      <span>
        {tk(t, `linkKinds.${kind}`)} · {label}
      </span>
      {removable ? (
        <Button
          size="sm"
          variant="ghost"
          disabled={busy !== null}
          aria-label={t("removeLink")}
          onClick={() => void run("remove", () => apiFetch(`${base}/links/${id}/remove`, { method: "POST", locale }))}
        >
          <Trash2 className="size-3" aria-hidden />
        </Button>
      ) : null}
      {error ? <span className="text-destructive">{error}</span> : null}
    </li>
  );
}

function ReviewForm({ base }: { base: string }) {
  const t = useTranslations("Documents");
  const locale = useLocale();
  const { busy, error, run } = useAction();
  const [status, setStatus] = useState<ReviewStatus>("accepted");
  const [note, setNote] = useState("");
  const [internal, setInternal] = useState("");
  const [localError, setLocalError] = useState<string | null>(null);
  return (
    <form
      className="flex flex-col gap-2"
      onSubmit={(e) => {
        e.preventDefault();
        if (reviewNeedsNote(status) && note.trim().length < NOTE_MIN) return setLocalError(t("errors.reviewNote"));
        setLocalError(null);
        void run("review", async () => {
          await apiFetch(`${base}/reviews`, {
            method: "POST",
            locale,
            body: { status, note: note.trim() || null, internal_note: internal.trim() || null },
          });
          setNote("");
          setInternal("");
        });
      }}
    >
      {error || localError ? <Alert variant="error">{error ?? localError}</Alert> : null}
      <Field id={`rv-${base}`} label={t("review")}>
        <Select value={status} onChange={(e) => setStatus(e.target.value as ReviewStatus)} data-testid="review-status">
          {REVIEW_STATUSES.map((s) => (
            <option key={s} value={s}>
              {tk(t, `reviews.${s}`)}
            </option>
          ))}
        </Select>
      </Field>
      <Field id={`rvn-${base}`} label={t("reviewNote")} help={t("reviewNoteHelp")}>
        <Textarea value={note} onChange={(e) => setNote(e.target.value)} maxLength={4000} rows={2} data-testid="review-note" />
      </Field>
      <Field id={`rvi-${base}`} label={t("internalNote")} help={t("internalNoteHelp")}>
        <Textarea value={internal} onChange={(e) => setInternal(e.target.value)} maxLength={4000} rows={2} />
      </Field>
      <Button type="submit" size="sm" className="self-start" disabled={busy !== null} data-testid="review-submit">
        {busy ? <Loader2 className="animate-spin" aria-hidden /> : null}
        {t("saveReview")}
      </Button>
    </form>
  );
}

function LinkForm({ base, targets, canLinkRisks }: { base: string; targets: LinkTargets; canLinkRisks: boolean }) {
  const t = useTranslations("Documents");
  const locale = useLocale();
  const { busy, error, run } = useAction();
  const kinds: LinkKind[] = ["compliance", "finding", "vulnerability", ...(canLinkRisks ? (["risk"] as const) : [])];
  const [kind, setKind] = useState<LinkKind>("compliance");
  const [framework, setFramework] = useState(targets.frameworks[0] ?? "iso_27001");
  const [control, setControl] = useState("");
  const [target, setTarget] = useState("");
  const [note, setNote] = useState("");
  const [localError, setLocalError] = useState<string | null>(null);
  const options = kind === "finding" ? targets.findings : kind === "vulnerability" ? targets.vulnerabilities : kind === "risk" ? targets.risks : [];
  return (
    <form
      className="flex flex-col gap-2"
      onSubmit={(e) => {
        e.preventDefault();
        if (kind === "compliance" ? !control.trim() : !target) return setLocalError(t("errors.target"));
        setLocalError(null);
        void run("link", async () => {
          await apiFetch(`${base}/links`, {
            method: "POST",
            locale,
            body:
              kind === "compliance"
                ? { kind, framework, control_id: control.trim(), note: note.trim() || null }
                : { kind, target_id: target, note: note.trim() || null },
          });
          setControl("");
          setNote("");
        });
      }}
    >
      {error || localError ? <Alert variant="error">{error ?? localError}</Alert> : null}
      <Field id={`lk-${base}`} label={t("linkTo")} help={t("linkHelp")}>
        <Select
          value={kind}
          onChange={(e) => {
            setKind(e.target.value as LinkKind);
            setTarget("");
          }}
          data-testid="link-kind"
        >
          {kinds.map((k) => (
            <option key={k} value={k}>
              {tk(t, `linkKinds.${k}`)}
            </option>
          ))}
        </Select>
      </Field>
      {kind === "compliance" ? (
        <div className="grid gap-2 sm:grid-cols-2">
          <Field id={`lkf-${base}`} label={t("framework")}>
            <Select value={framework} onChange={(e) => setFramework(e.target.value)}>
              {(targets.frameworks.length ? targets.frameworks : ["iso_27001"]).map((f) => (
                <option key={f} value={f}>
                  {f}
                </option>
              ))}
            </Select>
          </Field>
          <Field id={`lkc-${base}`} label={t("control")}>
            <Input value={control} onChange={(e) => setControl(e.target.value)} maxLength={40} placeholder="A.5.15" data-testid="link-control" />
          </Field>
        </div>
      ) : (
        <Field id={`lkt-${base}`} label={t("target")}>
          <Select value={target} onChange={(e) => setTarget(e.target.value)} data-testid="link-target">
            <option value="">—</option>
            {options.map((o) => (
              <option key={o.id} value={o.id}>
                {o.label}
              </option>
            ))}
          </Select>
        </Field>
      )}
      <Field id={`lkn-${base}`} label={t("note")}>
        <Input value={note} onChange={(e) => setNote(e.target.value)} maxLength={4000} />
      </Field>
      <Button type="submit" size="sm" variant="outline" className="self-start" disabled={busy !== null} data-testid="link-submit">
        {busy ? <Loader2 className="animate-spin" aria-hidden /> : <Link2 aria-hidden />}
        {t("addLink")}
      </Button>
    </form>
  );
}
