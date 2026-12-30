"use client";

import { useLocale, useTranslations } from "next-intl";
import { useEffect, useRef, useState } from "react";
import { Loader2 } from "lucide-react";
import { ApiError, apiFetch } from "@/lib/api";
import { EACH, NOBODY, successors, type Departure, type OpenWork, type OrgRemoval, type WorkKind } from "@/lib/people";
import type { Member } from "@/lib/types";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Field } from "@/components/ui/field";
import { Select } from "@/components/ui/select";
import { ConfirmForm } from "./identity";
import { StandingList } from "./places";
import { RemovalState } from "./removal-state";

function useLoaded<T>(path: string) {
  const tc = useTranslations("Common");
  const locale = useLocale();
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<string | null>(null);
  const retry = tc("retry");
  useEffect(() => {
    let current = true;
    apiFetch<T>(path, { locale }).then(
      (d) => current && setData(d),
      (err: unknown) => current && setError(err instanceof ApiError && err.status ? err.message : retry),
    );
    return () => {
      current = false;
    };
  }, [path, locale, retry]);
  return { data, setData, error };
}

/** A panel opened from a row of the list: the focus goes to its title. */
function Panel({ title, testId, children }: { title: string; testId: string; children: React.ReactNode }) {
  const heading = useRef<HTMLHeadingElement>(null);
  useEffect(() => heading.current?.focus(), []);
  return (
    <section aria-label={title} data-testid={testId} className="my-2 flex max-w-2xl flex-col gap-3 rounded-md border p-4 text-sm">
      <h3 ref={heading} tabIndex={-1} className="font-semibold outline-none">
        {title}
      </h3>
      {children}
    </section>
  );
}

/** What is open in somebody's name, and who takes it, before their access ends (or after). */
export function LeavePanel({ base, member, others, onDone, onCancel }: { base: string; member: Member; others: Member[]; onDone: (d: Departure) => void; onCancel: () => void }) {
  const t = useTranslations("People");
  const tc = useTranslations("Common");
  const locale = useLocale();
  const path = `${base}/members/${member.user_id}`;
  const { data: work, error: failed } = useLoaded<OpenWork>(`${path}/open-work`);
  const [all, setAll] = useState(NOBODY);
  const [each, setEach] = useState<Partial<Record<WorkKind, string>>>({});
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const leaving = member.membership_active;

  async function send(w: OpenWork) {
    setBusy(true);
    setError(null);
    try {
      onDone(await apiFetch<Departure>(`${path}/leave`, { method: "POST", locale, body: { successors: successors(w, all, each) } }));
    } catch (err) {
      setError(err instanceof ApiError && err.status ? err.message : tc("retry"));
      setBusy(false);
    }
  }

  const people = others.map((m) => (
    <option key={m.user_id} value={m.user_id}>
      {m.full_name} ({m.email})
    </option>
  ));

  return (
    <Panel title={t(leaving ? "leaveTitle" : "handOverTitle", { name: member.full_name })} testId="leave-panel">
      {leaving ? <p>{t("leaveHelp")}</p> : null}
      {failed ? <Alert variant="error">{failed}</Alert> : null}
      {!work && !failed ? <p>{tc("loading")}</p> : null}
      {work ? (
        <form
          method="post"
          className="flex flex-col gap-3"
          onSubmit={(e) => {
            e.preventDefault();
            void send(work);
          }}
        >
          {work.total === 0 ? (
            <p>{t("nothingOpen")}</p>
          ) : (
            <>
              <p className="font-medium">{t("openTitle", { count: work.total })}</p>
              <ul className="flex flex-col gap-1">
                {work.kinds.map((k) => (
                  <li key={k.kind} data-kind={k.kind}>
                    <details>
                      <summary className="w-fit cursor-pointer">
                        {t(`work.${k.kind}`)}: {k.count}
                      </summary>
                      <ul className="ml-4 list-inside list-disc text-xs text-muted-foreground">
                        {k.items.map((i) => (
                          <li key={i.id} className="break-words">
                            {[i.label, i.title, i.audit].filter(Boolean).join(" · ")}
                          </li>
                        ))}
                        {k.count > k.items.length ? <li>{t("andMore", { count: k.count - k.items.length })}</li> : null}
                      </ul>
                    </details>
                  </li>
                ))}
              </ul>
              <Field id="leave-all" label={t("successor")} help={t("successorHelp")}>
                <Select value={all} onChange={(e) => setAll(e.target.value)}>
                  <option value={NOBODY}>{t("nobody")}</option>
                  {work.kinds.length > 1 ? <option value={EACH}>{t("each")}</option> : null}
                  {people}
                </Select>
              </Field>
              {all === EACH
                ? work.kinds.map((k) => (
                    <Field key={k.kind} id={`leave-${k.kind}`} label={t(`work.${k.kind}`)}>
                      <Select value={each[k.kind] ?? NOBODY} onChange={(e) => setEach((v) => ({ ...v, [k.kind]: e.target.value }))}>
                        <option value={NOBODY}>{t("nobody")}</option>
                        {people}
                      </Select>
                    </Field>
                  ))
                : null}
            </>
          )}
          {error ? (
            <p role="alert" className="text-destructive">
              {error}
            </p>
          ) : null}
          <div className="flex flex-wrap gap-2">
            {leaving || work.total > 0 ? (
              <Button type="submit" size="sm" variant={leaving ? "destructive" : "default"} disabled={busy}>
                {busy ? <Loader2 aria-hidden className="animate-spin" /> : null}
                {leaving ? t("endAccess") : t("handOver")}
              </Button>
            ) : null}
            <Button type="button" size="sm" variant="ghost" disabled={busy} onClick={onCancel}>
              {tc("cancel")}
            </Button>
          </div>
        </form>
      ) : null}
    </Panel>
  );
}

/** What went to whom, and what is left without an owner because the rules did not allow it. */
export function DepartureResult({ name, departure }: { name: string; departure: Departure }) {
  const t = useTranslations("People");
  const left = departure.items.some((i) => i.given < i.count);
  return (
    <Alert variant={left ? "warning" : "success"} data-testid="departure">
      <p>{departure.items.length === 0 ? t("leftClean", { name }) : t("leftTitle", { name })}</p>
      <ul className="list-inside list-disc">
        {departure.items.map((i) => (
          <li key={i.kind}>
            {i.successor ? t("given", { kind: t(`work.${i.kind}`), given: i.given, count: i.count, name: i.successor.full_name }) : t("notGiven", { kind: t(`work.${i.kind}`), count: i.count })}
          </li>
        ))}
      </ul>
      {left ? <p>{t("leftWithout")}</p> : null}
    </Alert>
  );
}

/** Asking that a member be removed from the platform. It shows only what concerns this organisation. */
export function RemovalPanel({ base, member, hasPassword, onClose }: { base: string; member: Member; hasPassword: boolean; onClose: () => void }) {
  const t = useTranslations("People");
  const tc = useTranslations("Common");
  const locale = useLocale();
  const path = `${base}/people/${member.user_id}/removal`;
  const { data, setData, error } = useLoaded<OrgRemoval>(path);
  const open = data?.removal?.can_cancel;
  return (
    <Panel title={t("removeMemberTitle", { name: member.full_name })} testId="removal-panel">
      <p>{t("removeMemberHelp")}</p>
      {error ? <Alert variant="error">{error}</Alert> : null}
      {!data && !error ? <p>{tc("loading")}</p> : null}
      {data?.removal ? <RemovalState removal={data.removal} cancelPath={`${path}/cancel`} onChange={(removal) => setData({ ...data, removal })} /> : null}
      {data && data.standing.length > 0 ? <StandingList standing={data.standing} /> : null}
      {data && !open ? (
        <ConfirmForm
          id="member-removal"
          destructive
          hasPassword={hasPassword}
          submit={t("askRemoval")}
          reasonLabel={t("reason")}
          reasonHelp={t("reasonHelp")}
          onCancel={onClose}
          onConfirm={async (body) => setData({ ...data, removal: await apiFetch(path, { method: "POST", locale, body }) })}
        />
      ) : (
        <Button size="sm" variant="ghost" className="w-fit" onClick={onClose}>
          {t("close")}
        </Button>
      )}
    </Panel>
  );
}
