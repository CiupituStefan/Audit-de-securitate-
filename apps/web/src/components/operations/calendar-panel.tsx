"use client";

import { useLocale, useTranslations } from "next-intl";
import { useState } from "react";
import { CalendarPlus, Loader2 } from "lucide-react";
import { apiFetch } from "@/lib/api";
import {
  CALENDAR_KINDS,
  formatInZone,
  isMeeting,
  newIdempotencyKey,
  validateEvent,
  zonedToIso,
  type CalendarEvent,
  type CalendarKind,
  type FieldErrors,
} from "@/lib/operations";
import type { UserRef } from "@/lib/types";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Select } from "@/components/ui/select";
import { Textarea } from "@/components/ui/textarea";
import { HistoryToggle } from "./history-toggle";
import { useAction } from "./use-action";

const DEFAULT_TZ = "Europe/Bucharest";

/** Audit calendar: list, schedule, reschedule and cancel (overlaps refused by the API). */
export function CalendarPanel({
  auditId,
  events,
  people,
  clientPeople = [],
  canManage,
}: {
  auditId: string;
  events: CalendarEvent[];
  people: UserRef[];
  /** Client contacts: invited only to meetings visible to the client. */
  clientPeople?: UserRef[];
  canManage: boolean;
}) {
  const t = useTranslations("Operations");
  return (
    <div className="flex flex-col gap-4">
      <p className="text-xs text-muted-foreground">{t("calendar.noExternal")}</p>
      {canManage ? <NewEvent auditId={auditId} people={people} clientPeople={clientPeople} /> : null}
      <EventList auditId={auditId} events={events} canManage={canManage} />
    </div>
  );
}

export function EventList({ auditId, events, canManage }: { auditId?: string; events: CalendarEvent[]; canManage: boolean }) {
  const t = useTranslations("Operations");
  if (events.length === 0)
    return (
      <p className="rounded-md border border-dashed p-6 text-center text-sm text-muted-foreground" data-testid="calendar-empty">
        {t("calendar.empty")}
      </p>
    );
  return (
    <ul className="flex flex-col gap-3" data-testid="calendar-list">
      {events.map((ev) => (
        <EventRow key={ev.id} auditId={auditId ?? ev.audit_id} event={ev} canManage={canManage} showAudit={!auditId} />
      ))}
    </ul>
  );
}

function EventRow({ auditId, event, canManage, showAudit }: { auditId: string; event: CalendarEvent; canManage: boolean; showAudit: boolean }) {
  const t = useTranslations("Operations");
  const locale = useLocale();
  const { busy, error, run } = useAction();
  const [mode, setMode] = useState<"none" | "cancel" | "reschedule">("none");
  const [reason, setReason] = useState("");
  const [start, setStart] = useState("");
  const [end, setEnd] = useState("");
  const [formError, setFormError] = useState<string | null>(null);
  const cancelled = event.status === "cancelled";
  const meeting = isMeeting(event.kind);
  const when = formatInZone(event.starts_at, event.timezone, locale);
  const until = meeting ? formatInZone(event.ends_at, event.timezone, locale) : null;

  return (
    <li className="rounded-lg border bg-card p-4" data-testid={`event-${event.title}`}>
      <div className="flex flex-col gap-2 sm:flex-row sm:items-start sm:justify-between">
        <div className="min-w-0">
          <p className={`font-medium break-words ${cancelled ? "line-through" : ""}`}>{event.title}</p>
          <p className="text-xs text-muted-foreground">
            {t(`calendar.kinds.${event.kind}` as Parameters<typeof t>[0])}
            {showAudit ? <> · {event.audit_reference}</> : null}
          </p>
          <p className="mt-1 text-sm">
            <time dateTime={event.starts_at}>{t("calendar.inZone", { time: when, zone: event.timezone })}</time>
            {until ? <> – <time dateTime={event.ends_at}>{until}</time></> : null}
          </p>
          {event.location ? <p className="text-xs text-muted-foreground break-words">{event.location}</p> : null}
          {event.attendees.length > 0 ? <p className="text-xs text-muted-foreground">{event.attendees.map((a) => a.full_name).join(", ")}</p> : null}
          {cancelled && event.cancel_reason ? <p className="mt-1 whitespace-pre-wrap text-xs text-muted-foreground">{event.cancel_reason}</p> : null}
        </div>
        <div className="flex shrink-0 flex-wrap items-center gap-2">
          <Badge variant="neutral">{t(`calendar.visibilities.${event.visibility}` as Parameters<typeof t>[0])}</Badge>
          {cancelled ? <Badge variant="danger">{t("calendar.cancelled")}</Badge> : null}
        </div>
      </div>
      {error ? (
        <div className="mt-2">
          <Alert variant="error">{error}</Alert>
        </div>
      ) : null}
      {canManage && !cancelled ? (
        <div className="mt-3 flex flex-wrap gap-2">
          <Button size="sm" variant="outline" onClick={() => setMode(mode === "reschedule" ? "none" : "reschedule")}>
            {t("calendar.reschedule")}
          </Button>
          <Button size="sm" variant="ghost" onClick={() => setMode(mode === "cancel" ? "none" : "cancel")} data-testid="event-cancel-open">
            {t("calendar.cancel")}
          </Button>
        </div>
      ) : null}
      {mode === "cancel" ? (
        <form
          className="mt-3 flex flex-col gap-2 sm:flex-row sm:items-end"
          onSubmit={(e) => {
            e.preventDefault();
            if (reason.trim().length < 3) return setFormError(t("errors.noteRequired"));
            setFormError(null);
            void run("cancel", () =>
              apiFetch(`/audits/${auditId}/calendar/${event.id}/cancel`, { method: "POST", locale, body: { version: event.version, reason } }),
            );
          }}
        >
          <div className="flex-1">
            <Field id={`cancel-${event.id}`} label={t("calendar.cancelReason")} error={formError}>
              <Input value={reason} onChange={(e) => setReason(e.target.value)} maxLength={2000} />
            </Field>
          </div>
          <Button type="submit" size="sm" variant="destructive" disabled={busy !== null} data-testid="event-cancel">
            {t("confirm")}
          </Button>
        </form>
      ) : null}
      {mode === "reschedule" ? (
        <form
          className="mt-3 grid gap-2 sm:grid-cols-3 sm:items-end"
          onSubmit={(e) => {
            e.preventDefault();
            const startsAt = zonedToIso(start, event.timezone);
            const endsAt = end ? zonedToIso(end, event.timezone) : null;
            if (!startsAt) return setFormError(t("errors.required"));
            if (meeting && end && end <= start) return setFormError(t("errors.endBeforeStart"));
            setFormError(null);
            void run("reschedule", () =>
              apiFetch(`/audits/${auditId}/calendar/${event.id}`, {
                method: "PATCH",
                locale,
                body: { version: event.version, starts_at: startsAt, ...(endsAt ? { ends_at: endsAt } : {}) },
              }),
            );
          }}
        >
          <Field id={`rs-start-${event.id}`} label={`${t("calendar.newStart")} (${event.timezone})`} error={formError}>
            <Input type="datetime-local" value={start} onChange={(e) => setStart(e.target.value)} />
          </Field>
          {meeting ? (
            <Field id={`rs-end-${event.id}`} label={t("calendar.newEnd")}>
              <Input type="datetime-local" value={end} onChange={(e) => setEnd(e.target.value)} />
            </Field>
          ) : (
            <span />
          )}
          <Button type="submit" size="sm" disabled={busy !== null}>
            {t("calendar.saveReschedule")}
          </Button>
        </form>
      ) : null}
      <div className="mt-2">
        <HistoryToggle path={`/audits/${auditId}/calendar/${event.id}/history`} />
      </div>
    </li>
  );
}

function NewEvent({ auditId, people, clientPeople }: { auditId: string; people: UserRef[]; clientPeople: UserRef[] }) {
  const t = useTranslations("Operations");
  const tc = useTranslations("Common");
  const locale = useLocale();
  const { busy, error, fields, run } = useAction();
  const [open, setOpen] = useState(false);
  const [kind, setKind] = useState<CalendarKind>("technical_meeting");
  const [title, setTitle] = useState("");
  const [description, setDescription] = useState("");
  const [location, setLocation] = useState("");
  const [start, setStart] = useState("");
  const [end, setEnd] = useState("");
  const [tz, setTz] = useState(DEFAULT_TZ);
  const [visibility, setVisibility] = useState<"team" | "engagement">("team");
  const [remind, setRemind] = useState("60");
  const [attendees, setAttendees] = useState<string[]>([]);
  const [errors, setErrors] = useState<FieldErrors>({});
  const [key, setKey] = useState(newIdempotencyKey);
  const meeting = isMeeting(kind);

  if (!open)
    return (
      <Button type="button" className="self-start" onClick={() => setOpen(true)} data-testid="event-new">
        <CalendarPlus aria-hidden /> {t("calendar.new")}
      </Button>
    );

  return (
    <Card>
      <CardHeader>
        <CardTitle>{t("calendar.new")}</CardTitle>
      </CardHeader>
      <CardContent>
        <form
          className="grid gap-3 sm:grid-cols-2"
          noValidate
          onSubmit={(e) => {
            e.preventDefault();
            const v = validateEvent({ title, kind, starts_local: start, ends_local: end, timezone: tz });
            setErrors(v);
            if (Object.keys(v).length) return;
            const startsAt = zonedToIso(start, tz);
            const endsAt = meeting ? zonedToIso(end, tz) : null;
            if (!startsAt || (meeting && !endsAt)) return setErrors({ starts_local: "required" });
            void run("create", async () => {
              await apiFetch(`/audits/${auditId}/calendar`, {
                method: "POST",
                locale,
                idempotencyKey: key,
                body: {
                  kind,
                  title,
                  description: description || null,
                  location: location || null,
                  starts_at: startsAt,
                  ends_at: endsAt,
                  timezone: tz,
                  visibility,
                  remind_minutes: remind === "" ? null : Number(remind),
                  attendee_ids: attendees,
                },
              });
              setTitle("");
              setKey(newIdempotencyKey());
              setOpen(false);
            });
          }}
        >
          {error ? (
            <div className="sm:col-span-2">
              <Alert variant="error">{error}</Alert>
            </div>
          ) : null}
          <Field id="ev-kind" label={t("calendar.kind")}>
            <Select value={kind} onChange={(e) => setKind(e.target.value as CalendarKind)}>
              {CALENDAR_KINDS.map((k) => (
                <option key={k} value={k}>
                  {t(`calendar.kinds.${k}` as Parameters<typeof t>[0])}
                </option>
              ))}
            </Select>
          </Field>
          <Field id="ev-title" label={t("calendar.titleField")} error={errors.title ? t(`errors.${errors.title}` as Parameters<typeof t>[0]) : fields.title}>
            <Input value={title} onChange={(e) => setTitle(e.target.value)} maxLength={200} />
          </Field>
          <Field id="ev-start" label={t("calendar.start")} error={errors.starts_local ? t(`errors.${errors.starts_local}` as Parameters<typeof t>[0]) : fields.starts_at}>
            <Input type="datetime-local" value={start} onChange={(e) => setStart(e.target.value)} />
          </Field>
          {meeting ? (
            <Field id="ev-end" label={t("calendar.end")} error={errors.ends_local ? t(`errors.${errors.ends_local}` as Parameters<typeof t>[0]) : fields.ends_at}>
              <Input type="datetime-local" value={end} onChange={(e) => setEnd(e.target.value)} />
            </Field>
          ) : (
            <span />
          )}
          <Field id="ev-tz" label={t("calendar.timezone")} help={t("calendar.timezoneHelp")} error={errors.timezone ? t(`errors.${errors.timezone}` as Parameters<typeof t>[0]) : fields.timezone}>
            <Input value={tz} onChange={(e) => setTz(e.target.value)} maxLength={64} />
          </Field>
          <Field id="ev-visibility" label={t("calendar.visibility")}>
            <Select value={visibility} onChange={(e) => {
                const v = e.target.value as "team" | "engagement";
                setVisibility(v);
                if (v === "team") setAttendees((a) => a.filter((id) => !clientPeople.some((c) => c.id === id)));
              }}>
              <option value="team">{t("calendar.visibilities.team")}</option>
              <option value="engagement">{t("calendar.visibilities.engagement")}</option>
            </Select>
          </Field>
          <Field id="ev-location" label={t("calendar.location")}>
            <Input value={location} onChange={(e) => setLocation(e.target.value)} maxLength={300} />
          </Field>
          <Field id="ev-remind" label={t("calendar.remind")}>
            <Input type="number" min={0} max={20160} value={remind} onChange={(e) => setRemind(e.target.value)} />
          </Field>
          <div className="sm:col-span-2">
            <Field id="ev-description" label={t("calendar.description")}>
              <Textarea value={description} onChange={(e) => setDescription(e.target.value)} maxLength={4000} rows={2} />
            </Field>
          </div>
          {people.length > 0 || (visibility === "engagement" && clientPeople.length > 0) ? (
            <fieldset className="sm:col-span-2">
              <legend className="text-sm font-medium">{t("calendar.attendees")}</legend>
              <div className="mt-2 flex flex-wrap gap-3">
                {[...people, ...(visibility === "engagement" ? clientPeople : [])].map((p) => (
                  <label key={p.id} className="flex items-center gap-2 text-sm">
                    <input
                      type="checkbox"
                      checked={attendees.includes(p.id)}
                      onChange={(e) => setAttendees(e.target.checked ? [...attendees, p.id] : attendees.filter((a) => a !== p.id))}
                    />
                    {p.full_name}
                  </label>
                ))}
              </div>
              {fields.attendee_ids ? <p className="mt-1 text-xs text-destructive">{fields.attendee_ids}</p> : null}
            </fieldset>
          ) : null}
          <div className="flex gap-2 sm:col-span-2">
            <Button type="submit" disabled={busy !== null} data-testid="event-create">
              {busy === "create" ? <Loader2 className="animate-spin" aria-hidden /> : null}
              {t("calendar.create")}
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
