"use client";

import { useState } from "react";
import { useTranslations } from "next-intl";
import { useRouter } from "@/i18n/navigation";
import { ApiError } from "@/lib/api";

/**
 * One pending action at a time, the API's localised error message on failure and a
 * server refresh on success (the server is the source of truth for every list).
 */
export function useAction() {
  const tc = useTranslations("Common");
  const router = useRouter();
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [fields, setFields] = useState<Record<string, string>>({});

  async function run(key: string, fn: () => Promise<unknown>, { refresh = true }: { refresh?: boolean } = {}): Promise<boolean> {
    setBusy(key);
    setError(null);
    setFields({});
    try {
      await fn();
      if (refresh) router.refresh();
      return true;
    } catch (err) {
      if (err instanceof ApiError) {
        setError(err.message);
        setFields(err.fields);
      } else {
        setError(tc("retry"));
      }
      return false;
    } finally {
      setBusy(null);
    }
  }

  return { busy, error, fields, run, setError };
}
