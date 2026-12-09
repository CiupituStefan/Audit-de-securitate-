import type { LucideIcon } from "lucide-react";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";

export function EmptyStateCard({ title, body, icon: Icon }: { title: string; body: string; icon: LucideIcon }) {
  return (
    <Card>
      <CardHeader>
        <CardTitle>{title}</CardTitle>
      </CardHeader>
      <CardContent>
        <div className="flex flex-col items-start gap-3 rounded-md border border-dashed p-6">
          <Icon aria-hidden className="size-5 text-muted-foreground" />
          <p className="max-w-prose text-sm text-muted-foreground">{body}</p>
        </div>
      </CardContent>
    </Card>
  );
}
