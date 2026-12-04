import type {
  AuthErrorCode,
  PasskeyAssertionBody,
  PasskeyCreationOptionsResponse,
  PasskeyRegistrationBody,
  PasskeyRequestOptionsResponse,
} from "@identkit/web/contract";

/** The WebAuthn options that the handler sends, in their JSON form. */
export type RequestOptionsJSON = PasskeyRequestOptionsResponse["options"];
export type CreationOptionsJSON = PasskeyCreationOptionsResponse["options"];

/** `PublicKeyCredential.toJSON()` of an assertion and of a registration. */
export type AssertionJSON = PasskeyAssertionBody["response"];
export type RegistrationJSON = PasskeyRegistrationBody["response"];

/**
 * Why a call did not succeed. It never holds a token, a flow id or the text of the response:
 * - an error code of the handler, with the HTTP status;
 * - `rate_limited` with `retryAfter` in seconds, or null if the answer named no time, and
 *   `flowEnded` if a lock on a code check ended its flow: a new code starts a new one;
 * - `network_error`: the request did not reach the handler;
 * - `unexpected_response`: the answer is not the JSON that the route promises;
 * - `aborted`: the caller aborted the request.
 */
export type AuthClientError =
  | { code: "rate_limited"; status: 429; retryAfter: number | null; flowEnded?: true }
  | { code: Exclude<AuthErrorCode, "rate_limited">; status: number }
  | { code: "network_error" }
  | { code: "unexpected_response"; status: number }
  | { code: "aborted" };

/** Every call answers with this union. An expected outcome never throws. */
export type AuthResult<T> = { ok: true; data: T } | { ok: false; error: AuthClientError };

/**
 * Why a passkey ceremony in the browser did not succeed:
 * - `webauthn_unsupported`: the browser has no WebAuthn;
 * - `webauthn_cancelled`: the person closed the dialog, or it timed out (`NotAllowedError`);
 * - `webauthn_failed`: any other error of the browser, by its `name`. `InvalidStateError` at
 *   enrolment means that the authenticator holds a passkey for this account already.
 */
export type WebAuthnError =
  | { code: "webauthn_unsupported" }
  | { code: "webauthn_cancelled" }
  | { code: "webauthn_failed"; name: string };

/** The `error` of every hook. */
export type AuthHookError = AuthClientError | WebAuthnError;
