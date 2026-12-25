"use client";

import { useFormatter, useLocale, useTranslations } from "next-intl";
import { useState } from "react";
import { FilePlus2, Loader2, Lock } from "lucide-react";
import { Link, useRouter } from "@/i18n/navigation";
import { apiFetch } from "@/lib/api";
import {
  CLASSIFICATIONS,
  DOC_TYPES,
  TITLE_MAX,
  TITLE_MIN,
  cleanTags,
  dateState,
  tagsError,
  type Classification,
  type DocType,
  type LibraryDocument,
  type PendingApproval,
} from "@/lib/library";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Select } from "@/components/ui/select";
import { Textarea } from "@/components/ui/textarea";
import { useAction } from "@/components/operations/use-action";

type T = ReturnType<typeof useTranslations<"Documents">>;
export const tk = (t: T, key: string) => t(key as Parameters<T>[0]);

export function DateBadge({ day, today, kind }: { day: string | null; today: string; kind: "review" | "expiry" }) {
  const t = useTranslations("Documents");
  const format = useFormatter();
  const state = dateState(day, today);
  if (state === "none" || !day) return null;
  const variant = state === "past" ? "danger" : state === "soon" ? "warning" : "neutral";
  return (
    <Badge variant={variant} data-testid={`date-${kind}`}>
      {t(kind === "review" ? "reviewOn" : "expiresOn", {
        date: format.dateTime(new Date(`${day}T00:00:00Z`), { dateStyle: "medium", timeZone: "UTC" }),
      })}
    </Badge>
  );
}

/** The client's document library: list, filter, create; restricted documents are visible
 * only to administrators, the owner and the creator (filtered by the API). */
export function DocumentLibrary({
  documents,
  orgs,
  orgId,
  approvals,
  today,
  includeArchived,
}: {
  documents: LibraryDocument[];
  orgs: { id: string; name: string }[];
  orgId: string;
  approvals: PendingApproval[];
  today: string;
  includeArchived: boolean;
}) {
  const t = useTranslations("Documents");
  const router = useRouter();
  const [q, setQ] = useState("");
  const shown = documents.filter((d) => {
    const needle = q.trim().toLowerCase();
    return !needle || d.title.toLowerCase().includes(needle) || d.reference.toLowerCase().includes(needle) || d.tags.some((x) => x.toLowerCase().includes(needle));
  });
  return (
    <div className="flex flex-col gap-4">
      {orgs.length > 1 ? (
        <Field id="lib-org" label={t("organization")}>
          <Select value={orgId} onChange={(e) => router.push(`/app/documents?org=${e.target.value}`)}>
            {orgs.map((o) => (
              <option key={o.id} value={o.id}>
                {o.name}
              </option>
            ))}
          </Select>
        </Field>
      ) : null}
      {approvals.length > 0 ? (
        <Card data-testid="pending-approvals">
          <CardHeader>
            <CardTitle>{t("pendingApprovals")}</CardTitle>
          </CardHeader>
          <CardContent>
            <ul className="flex flex-col gap-1 text-sm">
              {approvals.map((a) => (
                <li key={a.share.id}>
                  <Link href={`/app/documents/${a.document_id}`} className="hover:underline">
                    {a.reference} · {a.title}
                  </Link>{" "}
                  <span className="text-muted-foreground">
                    → {a.share.audit_reference} ({a.share.requested_by?.full_name ?? "—"})
                  </span>
                </li>
              ))}
            </ul>
          </CardContent>
        </Card>
      ) : null}
      <NewDocument orgId={orgId} />
      <div className="flex flex-wrap items-end gap-3">
        <Field id="lib-q" label={t("search")}>
          <Input value={q} onChange={(e) => setQ(e.target.value)} maxLength={100} data-testid="library-search" />
        </Field>
        <Link
          href={`/app/documents?org=${orgId}${includeArchived ? "" : "&archived=1"}`}
          className="pb-2 text-sm underline-offset-4 hover:underline"
          data-testid="toggle-archived"
        >
          {includeArchived ? t("hideArchived") : t("showArchived")}
        </Link>
      </div>
      {shown.length === 0 ? (
        <p className="rounded-md border border-dashed p-6 text-center text-sm text-muted-foreground" data-testid="library-empty">
          {t("empty")}
        </p>
      ) : (
        <ul className="grid gap-3 md:grid-cols-2" data-testid="library-list">
          {shown.map((d) => (
            <li key={d.id} className="rounded-lg border bg-card p-4" data-testid={`library-doc-${d.reference}`}>
              <div className="flex items-start justify-between gap-2">
                <Link href={`/app/documents/${d.id}`} className="font-medium break-words hover:underline">
                  {d.reference} · {d.title}
                </Link>
                <Badge variant={d.status === "ACTIVE" ? "success" : d.status === "DRAFT" ? "warning" : "neutral"}>
                  {tk(t, `statuses.${d.status}`)}
                </Badge>
              </div>
              <div className="mt-1 flex flex-wrap items-center gap-1 text-xs text-muted-foreground">
                <span>{tk(t, `types.${d.doc_type}`)}</span>·
                <span className="inline-flex items-center gap-1">
                  {d.classification === "restricted" ? <Lock className="size-3" aria-hidden /> : null}
                  {tk(t, `classifications.${d.classification}`)}
                </span>
                {d.owner ? <>· {t("ownerName", { name: d.owner.full_name })}</> : null}
                {d.current_version ? <>· v{d.current_version.number}</> : <>· {t("noVersion")}</>}
              </div>
              <div className="mt-2 flex flex-wrap gap-1">
                {d.status === "ACTIVE" ? <DateBadge day={d.review_date} today={today} kind="review" /> : null}
                {d.status === "ACTIVE" ? <DateBadge day={d.expiry_date} today={today} kind="expiry" /> : null}
                {d.open_shares > 0 ? <Badge variant="info">{t("openShares", { count: d.open_shares })}</Badge> : null}
                {d.tags.map((tag) => (
                  <Badge key={tag} variant="neutral">
                    #{tag}
                  </Badge>
                ))}
              </div>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

function NewDocument({ orgId }: { orgId: string }) {
  const t = useTranslations("Documents");
  const tc = useTranslations("Common");
  const locale = useLocale();
  const router = useRouter();
  const { busy, error, fields, run } = useAction();
  const [open, setOpen] = useState(false);
  const [title, setTitle] = useState("");
  const [description, setDescription] = useState("");
  const [docType, setDocType] = useState<DocType>("policy");
  const [classification, setClassification] = useState<Classification>("internal");
  const [tags, setTags] = useState("");
  const [reviewDate, setReviewDate] = useState("");
  const [expiryDate, setExpiryDate] = useState("");
  const [localError, setLocalError] = useState<string | null>(null);
  if (!open)
    return (
      <Button className="self-start" onClick={() => setOpen(true)} data-testid="library-new">
        <FilePlus2 aria-hidden /> {t("newDocument")}
      </Button>
    );
  return (
    <Card>
      <CardHeader>
        <CardTitle>{t("newDocument")}</CardTitle>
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
            void run(
              "create",
              async () => {
                const d = await apiFetch<LibraryDocument>(`/organizations/${orgId}/library/documents`, {
                  method: "POST",
                  locale,
                  body: {
                    title: clean,
                    description: description.trim() || null,
                    doc_type: docType,
                    classification,
                    tags: tagList,
                    review_date: reviewDate || null,
                    expiry_date: expiryDate || null,
                  },
                });
                router.push(`/app/documents/${d.id}`);
              },
              { refresh: false },
            );
          }}
        >
          {error || localError ? (
            <div className="sm:col-span-2">
              <Alert variant="error">{error ?? localError}</Alert>
            </div>
          ) : null}
          <Field id="doc-title" label={t("title")} error={fields.title}>
            <Input value={title} onChange={(e) => setTitle(e.target.value)} maxLength={TITLE_MAX} data-testid="doc-title" />
          </Field>
          <Field id="doc-type" label={t("type")}>
            <Select value={docType} onChange={(e) => setDocType(e.target.value as DocType)} data-testid="doc-type">
              {DOC_TYPES.map((x) => (
                <option key={x} value={x}>
                  {tk(t, `types.${x}`)}
                </option>
              ))}
            </Select>
          </Field>
          <Field id="doc-class" label={t("classification")} help={t("classificationHelp")}>
            <Select value={classification} onChange={(e) => setClassification(e.target.value as Classification)} data-testid="doc-classification">
              {CLASSIFICATIONS.map((x) => (
                <option key={x} value={x}>
                  {tk(t, `classifications.${x}`)}
                </option>
              ))}
            </Select>
          </Field>
          <Field id="doc-tags" label={t("tags")} help={t("tagsHelp")}>
            <Input value={tags} onChange={(e) => setTags(e.target.value)} maxLength={500} />
          </Field>
          <Field id="doc-review" label={t("reviewDate")}>
            <Input type="date" value={reviewDate} onChange={(e) => setReviewDate(e.target.value)} />
          </Field>
          <Field id="doc-expiry" label={t("expiryDate")}>
            <Input type="date" value={expiryDate} onChange={(e) => setExpiryDate(e.target.value)} />
          </Field>
          <div className="sm:col-span-2">
            <Field id="doc-desc" label={t("description")}>
              <Textarea value={description} onChange={(e) => setDescription(e.target.value)} maxLength={4000} rows={3} />
            </Field>
          </div>
          <div className="flex gap-2 sm:col-span-2">
            <Button type="submit" disabled={busy !== null} data-testid="doc-create">
              {busy ? <Loader2 className="animate-spin" aria-hidden /> : null}
              {t("create")}
            </Button>
            <Button type="button" variant="ghost" onClick={() => setOpen(false)}>
              {tc("cancel")}
            </Button>
          </div>
        </form>
      </CardContent>
    </Card>
  );
}
