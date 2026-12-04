"use client";

import { useSearchParams } from "next/navigation";
import { SecondFactor } from "@/components/identkit/second-factor";
import { useRouter } from "@/i18n/navigation";
import { useIdentkitMessages } from "@/lib/identkit-messages";

const METHODS = ["passkey", "totp"] as const;
type Method = (typeof METHODS)[number];

/** The sign-in page passes the methods of the answer in `?methods=`; without them, show both. */
function methodsFrom(value: string | null): Method[] {
  const asked = (value ?? "").split(",");
  const known = METHODS.filter((method) => asked.includes(method));
  return known.length > 0 ? known : [...METHODS];
}

export function SecondFactorDemo() {
  const methods = methodsFrom(useSearchParams().get("methods"));
  const router = useRouter();
  return (
    <SecondFactor
      methods={methods}
      messages={useIdentkitMessages()}
      onSignedIn={() => router.push("/")}
      onRestart={() => router.push("/sign-in")}
    />
  );
}
