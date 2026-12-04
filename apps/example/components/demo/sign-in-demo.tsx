"use client";

import { useTranslations } from "next-intl";
import { EmailCodeSignIn } from "@/components/identkit/email-code-sign-in";
import { PasskeySignIn } from "@/components/identkit/passkey-sign-in";
import { Link, useRouter } from "@/i18n/navigation";
import { useIdentkitMessages } from "@/lib/identkit-messages";

export function SignInDemo() {
  const t = useTranslations("signIn");
  const messages = useIdentkitMessages();
  const router = useRouter();
  const toSecondFactor = (methods: readonly string[]) =>
    router.push({ pathname: "/second-factor", query: { methods: methods.join(",") } });
  return (
    <div className="grid gap-4">
      <EmailCodeSignIn
        messages={messages}
        onSignedIn={() => router.push("/")}
        onSecondFactor={toSecondFactor}
      />
      <p className="text-center text-sm text-muted-foreground">{t("or")}</p>
      <PasskeySignIn
        messages={messages}
        onSignedIn={() => router.push("/")}
        onSecondFactor={toSecondFactor}
      />
      <Link href="/link" className="text-center text-sm underline underline-offset-4">
        {t("linkInstead")}
      </Link>
    </div>
  );
}
