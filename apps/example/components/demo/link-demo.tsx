"use client";

import { useLinkRequest } from "@identkit/react";
import { useTranslations } from "next-intl";
import { useId, type FormEvent } from "react";
import { ErrorNotice, StatusText } from "@/components/identkit/form-notice";
import { LinkSignIn } from "@/components/identkit/link-sign-in";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Link, useRouter } from "@/i18n/navigation";
import { noticeFor } from "@/lib/identkit/notice";
import { useLinkToken } from "@/lib/identkit/use-link-token";
import { useIdentkitMessages } from "@/lib/identkit-messages";

/** The link page: it asks for a link, or signs in with the link that opened it. */
export function LinkDemo() {
  const token = useLinkToken();
  const t = useTranslations("link");
  const messages = useIdentkitMessages();
  const router = useRouter();
  if (token === null) return <LinkRequestForm />;
  return (
    <LinkSignIn
      token={token}
      messages={messages}
      onSignedIn={() => router.push("/")}
      onSecondFactor={(methods) =>
        router.push({ pathname: "/second-factor", query: { methods: methods.join(",") } })
      }
      requestNewLink={
        <Link href="/link" className="text-sm underline underline-offset-4">
          {t("requestNew")}
        </Link>
      }
    />
  );
}

/** The request form is app markup on top of `useLinkRequest`; the registry has no item for it. */
function LinkRequestForm() {
  const t = useTranslations("link");
  const { common } = useIdentkitMessages();
  const { state, error, retryAfter, cooldown, requestLink, resend } = useLinkRequest();
  const id = useId();
  const busy = state.status === "requesting";
  const submit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const email = new FormData(event.currentTarget).get("email");
    if (typeof email === "string") void requestLink(email.trim());
  };
  return (
    <Card>
      <CardHeader>
        <CardTitle>
          <h2>{t("title")}</h2>
        </CardTitle>
        <CardDescription>{t("description")}</CardDescription>
      </CardHeader>
      <CardContent className="grid gap-4">
        <form className="grid gap-4" onSubmit={submit} aria-busy={busy}>
          <div className="grid gap-2">
            <Label htmlFor={`${id}-email`}>{common.emailLabel}</Label>
            <Input
              id={`${id}-email`}
              name="email"
              type="email"
              required
              autoComplete="username"
              aria-describedby={`${id}-error`}
            />
          </div>
          <Button type="submit" disabled={busy}>
            {t("submit")}
          </Button>
        </form>
        {state.status === "link_sent" ? (
          <div className="grid gap-2">
            <p className="text-sm">{t("sent", { email: state.email })}</p>
            <Button
              type="button"
              variant="ghost"
              disabled={cooldown > 0}
              onClick={() => void resend()}
            >
              {t("resend")}
            </Button>
          </div>
        ) : null}
        <div id={`${id}-error`}>
          <ErrorNotice notice={noticeFor(error, common)} retryAfter={retryAfter} common={common} />
        </div>
        <StatusText>{busy ? common.working : null}</StatusText>
      </CardContent>
    </Card>
  );
}
