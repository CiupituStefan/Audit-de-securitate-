import { Badge } from "@/components/ui/badge";

export function PageHeader({ title, subtitle, badges }: { title: string; subtitle: string; badges?: React.ReactNode }) {
  return (
    <div className="flex flex-col gap-2">
      <div className="flex flex-wrap items-center gap-2">{badges}</div>
      <h1 className="text-2xl font-semibold tracking-tight">{title}</h1>
      <p className="text-sm text-muted-foreground">{subtitle}</p>
    </div>
  );
}

export { Badge };
