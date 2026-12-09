import { cn } from "@/lib/utils";

/** CYBERAUDIT PRO mark: a shield containing an audit check, on a geometric grid. */
export function LogoMark({ className }: { className?: string }) {
  return (
    <svg viewBox="0 0 32 32" aria-hidden="true" className={cn("size-8", className)}>
      <path
        d="M16 2.5 4.5 6.8v8.4c0 7.1 4.8 12.6 11.5 14.3 6.7-1.7 11.5-7.2 11.5-14.3V6.8L16 2.5Z"
        fill="currentColor"
        opacity="0.14"
      />
      <path
        d="M16 2.5 4.5 6.8v8.4c0 7.1 4.8 12.6 11.5 14.3 6.7-1.7 11.5-7.2 11.5-14.3V6.8L16 2.5Z"
        fill="none"
        stroke="currentColor"
        strokeWidth="1.8"
        strokeLinejoin="round"
      />
      <path d="m10.8 16.2 3.6 3.6 7-7.4" fill="none" stroke="currentColor" strokeWidth="2.2" strokeLinecap="round" strokeLinejoin="round" />
    </svg>
  );
}

export function Logo({
  className,
  inverse = false,
  compact = false,
}: {
  className?: string;
  inverse?: boolean;
  /** Hide the wordmark on small screens (mark only). */
  compact?: boolean;
}) {
  return (
    <span className={cn("inline-flex items-center gap-2.5", className)}>
      <LogoMark className={inverse ? "text-[#7fa6ff]" : "text-primary"} />
      <span
        className={cn(
          "whitespace-nowrap text-[15px] font-semibold tracking-[0.08em]",
          inverse ? "text-white" : "text-foreground",
          compact && "hidden sm:inline",
        )}
      >
        CYBERAUDIT<span className={inverse ? "text-[#7fa6ff]" : "text-primary"}> PRO</span>
      </span>
    </span>
  );
}
