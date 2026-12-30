"use client";

import { useTranslations } from "next-intl";
import { useState } from "react";
import { Check, Copy } from "lucide-react";
import { Button } from "@/components/ui/button";

/** Shown once: the platform keeps only their sums. */
export function CodesList({ codes }: { codes: string[] }) {
  const tc = useTranslations("Common");
  const [copied, setCopied] = useState(false);
  return (
    <>
      <ul data-testid="recovery-codes" className="grid grid-cols-2 gap-2 rounded-md border bg-muted p-4 font-mono text-sm">
        {codes.map((c) => (
          <li key={c}>{c}</li>
        ))}
      </ul>
      <Button
        variant="outline"
        onClick={async () => {
          await navigator.clipboard?.writeText(codes.join("\n"));
          setCopied(true);
        }}
      >
        {copied ? <Check aria-hidden /> : <Copy aria-hidden />}
        {copied ? tc("copied") : tc("copy")}
      </Button>
    </>
  );
}
