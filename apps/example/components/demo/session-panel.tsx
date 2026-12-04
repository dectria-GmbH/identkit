"use client";

import { useSession, useSignOut } from "@identkit/react";
import { useTranslations } from "next-intl";
import { useEffect } from "react";
import { StatusText } from "@/components/identkit/form-notice";
import { Button } from "@/components/ui/button";

export function SessionPanel() {
  const t = useTranslations("home");
  const { state, refresh } = useSession();
  const signOut = useSignOut();
  useEffect(() => {
    if (signOut.state.status === "signed_out") void refresh();
  }, [signOut.state.status, refresh]);

  const text =
    state.status === "loading"
      ? t("loading")
      : state.status === "signed_in"
        ? t("signedIn", { methods: state.session.authMethods.join(", ") })
        : state.status === "signed_out"
          ? t("signedOut")
          : t("unknown");
  return (
    <section aria-labelledby="session-title" className="grid gap-2 rounded-lg border p-4">
      <h2 id="session-title" className="font-medium">
        {t("session")}
      </h2>
      <StatusText className="text-foreground">{text}</StatusText>
      {state.status === "signed_in" ? (
        <Button
          type="button"
          variant="outline"
          className="justify-self-start"
          disabled={signOut.state.status === "signing_out"}
          onClick={() => void signOut.signOut()}
        >
          {t("signOut")}
        </Button>
      ) : null}
    </section>
  );
}
