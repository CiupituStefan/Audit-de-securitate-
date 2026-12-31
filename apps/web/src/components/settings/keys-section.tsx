"use client";

import { useFormatter, useLocale, useTranslations } from "next-intl";
import { useState } from "react";
import { useRouter } from "@/i18n/navigation";
import { apiFetch } from "@/lib/api";
import { type CreateOptions, createKey, type Key, type Keys } from "@/lib/keys";
import { useAction } from "@/components/operations/use-action";
import { KeyButton } from "@/components/keys/key-button";
import { useKeyError } from "@/components/keys/context";
import { ConfirmForm } from "@/components/people/identity";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";

const NAME_MAX = 80;

/** Sprint 22: what a false sign-in page cannot use. */
export function KeysSection({ state, hasPassword, recovered }: { state: Keys; hasPassword: boolean; recovered: boolean }) {
  const t = useTranslations("Keys");
  return (
    <div className="flex max-w-xl flex-col gap-4 text-sm" data-testid="keys">
      <p>{t("help")}</p>
      <p className="text-muted-foreground">{t("belongTo")}</p>
      {state.keys.length === 0 ? (
        <p>{t("none")}</p>
      ) : (
        <ul className="flex flex-col divide-y" data-testid="key-list">
          {state.keys.map((k) => (
            <OneKey key={k.id} k={k} canRemove={state.can_remove} hasPassword={hasPassword} recovered={recovered} />
          ))}
        </ul>
      )}
      {state.keys.length > 0 && !state.can_remove ? <p className="text-muted-foreground">{t("twoStay")}</p> : null}
      {state.can_add ? <AddKey hasPassword={hasPassword} recovered={recovered} /> : <p className="text-muted-foreground">{t("limit")}</p>}
      <Codes state={state} hasPassword={hasPassword} recovered={recovered} />
    </div>
  );
}

function OneKey({ k, canRemove, hasPassword, recovered }: { k: Key; canRemove: boolean; hasPassword: boolean; recovered: boolean }) {
  const t = useTranslations("Keys");
  const tc = useTranslations("Common");
  const locale = useLocale();
  const format = useFormatter();
  const router = useRouter();
  const { busy, error, fields, run } = useAction();
  const [open, setOpen] = useState<"rename" | "remove" | null>(null);
  const [name, setName] = useState(k.name);
  const day = (v: string) => format.dateTime(new Date(v), { dateStyle: "medium" });
  return (
    <li className="flex flex-col gap-3 py-3" data-testid="key">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex min-w-0 flex-col gap-0.5">
          <span className="flex flex-wrap items-center gap-2 font-medium">
            <span className="break-words">{k.name}</span>
            {k.alone ? <Badge variant="success">{t("alone")}</Badge> : null}
            {k.synced ? <Badge variant="info">{t("synced")}</Badge> : null}
          </span>
          <span className="text-xs text-muted-foreground">
            {t("added", { date: day(k.created_at) })} · {k.last_used_at ? t("used", { date: day(k.last_used_at) }) : t("neverUsed")}
          </span>
        </div>
        {open === null ? (
          <div className="flex gap-2">
            <Button size="sm" variant="outline" aria-label={t("renameOf", { name: k.name })} onClick={() => setOpen("rename")}>
              {t("rename")}
            </Button>
            {canRemove ? (
              <Button size="sm" variant="outline" aria-label={t("removeOf", { name: k.name })} onClick={() => setOpen("remove")}>
                {t("remove")}…
              </Button>
            ) : null}
          </div>
        ) : null}
      </div>
      {open === "rename" ? (
        <form
          method="post"
          className="flex max-w-sm flex-col gap-3"
          onSubmit={async (e) => {
            e.preventDefault();
            if (await run("rename", () => apiFetch(`/users/me/keys/${k.id}`, { method: "PATCH", locale, body: { name } }))) setOpen(null);
          }}
        >
          <Field id={`key-name-${k.id}`} label={t("name")} error={fields.name}>
            <Input required maxLength={NAME_MAX} value={name} onChange={(e) => setName(e.target.value)} />
          </Field>
          {error && !fields.name ? <Alert variant="error">{error}</Alert> : null}
          <div className="flex gap-2">
            <Button type="submit" size="sm" disabled={busy !== null || !name.trim()}>
              {t("rename")}
            </Button>
            <Button type="button" size="sm" variant="ghost" onClick={() => setOpen(null)}>
              {tc("cancel")}
            </Button>
          </div>
        </form>
      ) : null}
      {open === "remove" ? (
        <>
          <p>{t("removeHelp")}</p>
          <ConfirmForm
            id={`key-remove-${k.id}`}
            hasPassword={hasPassword}
            recovered={recovered}
            destructive
            submit={t("removeOf", { name: k.name })}
            onCancel={() => setOpen(null)}
            onConfirm={async (body) => {
              await apiFetch(`/users/me/keys/${k.id}/remove`, { method: "POST", locale, body });
              router.refresh();
            }}
          />
        </>
      ) : null}
    </li>
  );
}

function AddKey({ hasPassword, recovered }: { hasPassword: boolean; recovered: boolean }) {
  const t = useTranslations("Keys");
  const tc = useTranslations("Common");
  const locale = useLocale();
  const router = useRouter();
  const say = useKeyError();
  const [open, setOpen] = useState(false);
  const [name, setName] = useState("");
  // Confirmed, and the browser asked for the key: if its window was closed, it can ask again.
  const [asked, setAsked] = useState<CreateOptions | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [done, setDone] = useState(false);

  async function make(options: CreateOptions) {
    const made = await createKey(options);
    try {
      await apiFetch("/users/me/keys", { method: "POST", locale, body: { ...made, name: name.trim() } });
    } catch (err) {
      setAsked(null); // answered once; the next one begins again
      throw err;
    }
    setAsked(null);
    setOpen(false);
    setName("");
    setDone(true);
    router.refresh();
  }

  if (!open) {
    return (
      <div className="flex flex-col gap-3">
        {done ? <Alert variant="success">{t("addedNow")}</Alert> : null}
        <div>
          <Button
            variant="outline"
            onClick={() => {
              setOpen(true);
              setDone(false);
              setError(null);
            }}
          >
            {t("add")}…
          </Button>
        </div>
      </div>
    );
  }
  return (
    <div className="flex max-w-sm flex-col gap-3 rounded-md border p-4" data-testid="key-add">
      <p>{t("addHelp")}</p>
      <Field id="new-key-name" label={t("name")} help={t("nameHelp")}>
        <Input maxLength={NAME_MAX} value={name} disabled={asked !== null} onChange={(e) => setName(e.target.value)} />
      </Field>
      {error ? <Alert variant="error">{error}</Alert> : null}
      {asked ? (
        <div className="flex flex-wrap gap-2">
          <KeyButton label={t("again")} variant="default" onPress={() => make(asked)} onError={setError} />
          <Button
            size="sm"
            variant="ghost"
            onClick={() => {
              setAsked(null);
              setOpen(false);
            }}
          >
            {tc("cancel")}
          </Button>
        </div>
      ) : name.trim() ? (
        <ConfirmForm
          id="key-add"
          hasPassword={hasPassword}
          recovered={recovered}
          submit={t("add")}
          onCancel={() => setOpen(false)}
          onConfirm={async (body) => {
            const { options } = await apiFetch<{ options: CreateOptions }>("/users/me/keys/new", { method: "POST", locale, body });
            setAsked(options);
            setError(null);
            // From here on the identity is confirmed: what goes wrong is told above, not there.
            await make(options).catch((err: unknown) => setError(say(err)));
          }}
        />
      ) : (
        <div className="flex gap-2">
          <Button size="sm" disabled>
            {t("add")}
          </Button>
          <Button size="sm" variant="ghost" onClick={() => setOpen(false)}>
            {tc("cancel")}
          </Button>
        </div>
      )}
    </div>
  );
}

function Codes({ state, hasPassword, recovered }: { state: Keys; hasPassword: boolean; recovered: boolean }) {
  const t = useTranslations("Keys");
  const locale = useLocale();
  const router = useRouter();
  const [open, setOpen] = useState(false);
  const off = state.codes_off;
  async function change(body: unknown) {
    await apiFetch(`/users/me/keys/${off ? "codes-on" : "codes-off"}`, { method: "POST", locale, body });
    setOpen(false);
    router.refresh();
  }
  return (
    <div className="flex flex-col gap-3 border-t pt-4" data-testid="codes-switch">
      <p>
        <Badge variant={off ? "success" : "warning"}>{t(off ? "codesOff" : "codesOn")}</Badge>
      </p>
      <p>{t(off ? "codesOffHelp" : "codesOnHelp")}</p>
      {!off && !state.can_turn_codes_off ? <p className="text-muted-foreground">{t("needTwo")}</p> : null}
      {open ? (
        <ConfirmForm
          key={off ? "on" : "off"}
          id="codes-switch"
          hasPassword={hasPassword}
          recovered={off && recovered}
          onlyKey={!off}
          submit={t(off ? "turnOn" : "turnOff")}
          onCancel={() => setOpen(false)}
          onConfirm={change}
        />
      ) : off || state.can_turn_codes_off ? (
        <div>
          <Button size="sm" variant="outline" onClick={() => setOpen(true)}>
            {t(off ? "turnOn" : "turnOff")}…
          </Button>
        </div>
      ) : null}
    </div>
  );
}
