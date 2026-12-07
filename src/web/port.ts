import type { Clock, EmailSignIn, Oidc, Passkeys, Sessions, StepUp, Totp } from "../index.js";

/**
 * The identkit calls that the handler may make: only calls that take a token, a code or a
 * ceremony response from the person. Administrative calls, which take bare ids and trust their
 * caller, are not part of this type, so the handler cannot reach them. An `Identkit` from
 * `createIdentkit` satisfies it.
 */
export interface AuthIdentkit {
  emailSignIn: Pick<
    EmailSignIn,
    "requestCode" | "verifyCode" | "requestLink" | "inspectLink" | "redeemLink"
  >;
  passkeys: Pick<
    Passkeys,
    | "startSignIn"
    | "finishSignIn"
    | "startSecondFactor"
    | "finishSecondFactor"
    | "startRegistration"
    | "finishRegistration"
  >;
  totp: Pick<Totp, "verifySecondFactor">;
  stepUp: Pick<
    StepUp,
    "requestEmailCode" | "verifyEmailCode" | "startPasskey" | "finishPasskey" | "verifyTotp"
  >;
  oidc: Pick<Oidc, "begin" | "finish">;
  sessions: Pick<Sessions, "validate" | "revoke">;
}

export type { Clock };
