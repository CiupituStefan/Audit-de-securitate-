"use client";

import { createContext, useContext, useEffect } from "react";
import { useTranslations } from "next-intl";
import { usePathname, useRouter } from "@/i18n/navigation";
import { ApiError } from "@/lib/api";
import { KeyNotGiven } from "@/lib/keys";

interface Mine {
  /** A key can take the place of the code. */
  hasKeys: boolean;
  /** It has to. */
  codesOff: boolean;
}

const Context = createContext<Mine>({ hasKeys: false, codesOff: false });

/** What every form that asks again who the person is has to know about their account. */
export function KeysProvider({ hasKeys, codesOff, children }: Mine & { children: React.ReactNode }) {
  return <Context value={{ hasKeys, codesOff }}>{children}</Context>;
}

export const useMyKeys = (): Mine => useContext(Context);

/** What to tell about an error that may come from the browser's own window. */
export function useKeyError(): (err: unknown) => string {
  const t = useTranslations("Keys");
  const tc = useTranslations("Common");
  return (err) => {
    if (err instanceof KeyNotGiven) return t(`errors.${err.why}`);
    return err instanceof ApiError && err.status ? (Object.values(err.fields)[0] ?? err.message) : tc("retry");
  };
}

/** Administrators who need a key and came in without one: only their settings are open. The API
 * refuses the rest whatever happens here. */
export function KeyGate({ required, children }: { required: boolean; children: React.ReactNode }) {
  const pathname = usePathname();
  const router = useRouter();
  const away = required && !pathname.startsWith("/app/settings");
  useEffect(() => {
    if (away) router.replace("/app/settings#keys");
  }, [away, router]);
  return away ? null : children;
}
