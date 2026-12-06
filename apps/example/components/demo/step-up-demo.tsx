"use client";

import { useTranslations } from "next-intl";
import { useState } from "react";
import { StatusText } from "@/components/identkit/form-notice";
import { StepUpDialog } from "@/components/identkit/step-up-dialog";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { useIdentkitMessages } from "@/lib/identkit-messages";

export function StepUpDemo() {
  const t = useTranslations("stepUp");
  const [open, setOpen] = useState(false);
  const [granted, setGranted] = useState(false);
  return (
    <Card>
      <CardHeader>
        <CardTitle>
          <h2>{t("title")}</h2>
        </CardTitle>
        <CardDescription>{t("description")}</CardDescription>
      </CardHeader>
      <CardContent className="grid gap-4">
        <Button type="button" onClick={() => setOpen(true)}>
          {t("open")}
        </Button>
        <StatusText>{granted ? t("granted") : null}</StatusText>
        <StepUpDialog
          open={open}
          onOpenChange={setOpen}
          methods={["passkey", "totp", "email_otp"]}
          messages={useIdentkitMessages()}
          onGranted={() => setGranted(true)}
        />
      </CardContent>
    </Card>
  );
}
