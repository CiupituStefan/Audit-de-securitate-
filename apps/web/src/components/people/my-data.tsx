"use client";

import { useLocale, useTranslations } from "next-intl";
import { useState } from "react";
import { apiDownload, apiFetch } from "@/lib/api";
import { isOpen, type MyData, type Removal } from "@/lib/people";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { ConfirmForm } from "./identity";
import { PlacesList, StandingList } from "./places";
import { RemovalState } from "./removal-state";

const BASE = "/users/me/personal-data";

export function MyDataView({ initial, hasPassword }: { initial: MyData; hasPassword: boolean }) {
  const t = useTranslations("People");
  const locale = useLocale();
  const [removal, setRemoval] = useState<Removal | null>(initial.removal);
  const [downloaded, setDownloaded] = useState(false);
  const [asking, setAsking] = useState(false);
  const open = isOpen(removal);

  return (
    <div className="flex flex-col gap-6">
      <Card data-testid="my-copy">
        <CardHeader>
          <CardTitle>{t("copyTitle")}</CardTitle>
        </CardHeader>
        <CardContent className="flex flex-col gap-4 text-sm">
          <p>{t("copyIn")}</p>
          <p className="text-muted-foreground">{t("copyOut")}</p>
          <ConfirmForm
            id="copy"
            hasPassword={hasPassword}
            submit={t("download")}
            onConfirm={async (proof) => {
              setDownloaded(false);
              await apiDownload(`${BASE}/copy`, proof, "my-data.zip", locale);
              setDownloaded(true);
            }}
          />
          <p role="status">{downloaded ? t("downloaded") : ""}</p>
        </CardContent>
      </Card>
      <Card>
        <CardHeader>
          <CardTitle>{t("whereTitle")}</CardTitle>
        </CardHeader>
        <CardContent className="flex flex-col gap-4">
          <p className="text-sm">{t("whereHelp")}</p>
          <PlacesList places={initial.places} />
        </CardContent>
      </Card>
      <Card data-testid="my-removal">
        <CardHeader>
          <CardTitle>{t("removeTitle")}</CardTitle>
        </CardHeader>
        <CardContent className="flex flex-col gap-4 text-sm">
          <p>{t("removeHelp", { days: initial.wait_days })}</p>
          <Alert variant="warning">{t("notErasure")}</Alert>
          {removal ? <RemovalState removal={removal} cancelPath={`${BASE}/removal/cancel`} onChange={setRemoval} /> : null}
          <StandingList standing={initial.standing} />
          {open ? null : asking ? (
            <ConfirmForm
              id="removal"
              destructive
              hasPassword={hasPassword}
              submit={t("askRemoval")}
              reasonLabel={t("reason")}
              reasonHelp={t("reasonHelp")}
              onCancel={() => setAsking(false)}
              onConfirm={async (body) => {
                setRemoval(await apiFetch<Removal>(`${BASE}/removal`, { method: "POST", locale, body }));
                setAsking(false);
              }}
            />
          ) : (
            <Button size="sm" variant="outline" className="w-fit" onClick={() => setAsking(true)}>
              {t("askRemoval")}…
            </Button>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
