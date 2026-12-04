const PLACEHOLDER = /\{(\w+)\}/g;

/** Fills `{name}` placeholders. A placeholder without a value stays as it is. */
export function format(template: string, values: Record<string, string>): string {
  return template.replace(PLACEHOLDER, (match, name: string) => values[name] ?? match);
}

/** Seconds as `m:ss`, for example `4:59` or `0:07`. */
export function formatCountdown(seconds: number): string {
  const whole = Math.max(0, Math.ceil(seconds));
  const minutes = Math.floor(whole / 60);
  const rest = whole % 60;
  return `${minutes}:${String(rest).padStart(2, "0")}`;
}

/**
 * The visible text of the identkit screens. Ship it per locale (`messages/de.ts`,
 * `messages/en.ts`) or build it from your own i18n catalog. A text may hold placeholders in
 * braces, for example `{email}`; `format()` fills them.
 *
 * Wording rules that keep the screens safe:
 * - No text says whether an account exists. A mailed code or link reads the same for every
 *   address.
 * - Every failed passkey sign-in shows one text, `passkey.failed`.
 * - A rate limit shows `common.rateLimited` and a countdown, never which limit fired.
 */
export interface IdentkitMessages {
  common: {
    emailLabel: string;
    codeLabel: string;
    /** Shown while a request runs. */
    working: string;
    /** A limit fired. The countdown follows in `retryIn`. */
    rateLimited: string;
    /** A limit fired and the handler named no end. */
    rateLimitedLater: string;
    /** `{time}` is the countdown, for example `4:59`. */
    retryIn: string;
    networkError: string;
    serverError: string;
    notAllowed: string;
    /** Any other error. */
    failed: string;
    signedIn: string;
    /**
     * The first step worked, but the policy needs a second method that the account cannot use
     * here, for example because none is set up.
     */
    secondFactorUnavailable: string;
  };
  emailCode: {
    title: string;
    description: string;
    submitEmail: string;
    codeTitle: string;
    /** `{email}`: the address the person typed. The same for every address. */
    codeSent: string;
    codeHint: string;
    submitCode: string;
    resend: string;
    /** `{time}`: the countdown until a new code can go out. */
    resendIn: string;
    otherAddress: string;
    wrongCode: string;
    codeExpired: string;
    invalidEmail: string;
  };
  link: {
    title: string;
    checking: string;
    /** `{email}`: the address of the link. */
    confirmQuestion: string;
    confirm: string;
    missing: string;
    invalid: string;
    requestNew: string;
    /** Checks the link again after a network error or a limit. */
    retry: string;
  };
  passkey: {
    button: string;
    /** Shown while the browser shows its passkey dialog. */
    waiting: string;
    /** Shown while the browser offers passkeys in the e-mail field. */
    autofillHint: string;
    /** The one text for every failed passkey sign-in. */
    failed: string;
  };
  secondFactor: {
    title: string;
    description: string;
    passkeyButton: string;
    totpLabel: string;
    totpSubmit: string;
    or: string;
    wrongCode: string;
    passkeyFailed: string;
    expired: string;
    restart: string;
  };
  enrollment: {
    title: string;
    description: string;
    button: string;
    skip: string;
    waiting: string;
    registered: string;
    addAnother: string;
    cancelled: string;
    alreadyRegistered: string;
    stepUpRequired: string;
    invalidToken: string;
    signInRequired: string;
  };
  stepUp: {
    title: string;
    description: string;
    passkeyButton: string;
    totpLabel: string;
    totpSubmit: string;
    emailButton: string;
    /** The code went to the address of the account; the screen does not show it. */
    emailSent: string;
    emailCodeSubmit: string;
    resend: string;
    resendIn: string;
    or: string;
    close: string;
    wrongCode: string;
    codeExpired: string;
    passkeyFailed: string;
    noPasskey: string;
    noSession: string;
  };
}
