"use client";

import { useState } from "react";
import { KeyRound, Loader2 } from "lucide-react";
import { Button } from "@/components/ui/button";
import { useKeyError } from "./context";

/** Asks for a key in the browser's own window. */
export function KeyButton({
  label,
  onPress,
  onError,
  disabled = false,
  size = "sm",
  variant = "outline",
}: {
  label: string;
  onPress: () => Promise<void>;
  onError: (message: string | null) => void;
  disabled?: boolean;
  size?: "sm" | "lg";
  variant?: "outline" | "default" | "destructive";
}) {
  const say = useKeyError();
  const [busy, setBusy] = useState(false);
  return (
    <Button
      type="button"
      size={size}
      variant={variant}
      disabled={busy || disabled}
      onClick={async () => {
        setBusy(true);
        onError(null);
        try {
          await onPress();
        } catch (err) {
          onError(say(err));
        } finally {
          setBusy(false);
        }
      }}
    >
      {busy ? <Loader2 className="animate-spin" aria-hidden /> : <KeyRound aria-hidden />}
      {label}
    </Button>
  );
}
