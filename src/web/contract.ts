/**
 * The JSON contract between the auth handler and a browser client. This module has no runtime
 * dependency: a client bundle can import it without server code.
 */
import type {
  AuthenticationResponseJSON,
  PasskeyCreationOptions,
  PasskeyRequestOptions,
  RegistrationResponseJSON,
} from "../index.js";

/**
 * Paths below the handler's `basePath`, by route name. `session` and `oidcCallback` answer GET;
 * every other route answers POST only.
 */
export const AUTH_ROUTES = {
  emailRequest: "/email/request",
  emailVerify: "/email/verify",
  linkRequest: "/link/request",
  linkInspect: "/link/inspect",
  linkRedeem: "/link/redeem",
  passkeySignInOptions: "/passkey/sign-in/options",
  passkeySignInVerify: "/passkey/sign-in/verify",
  secondFactorPasskeyOptions: "/second-factor/passkey/options",
  secondFactorPasskeyVerify: "/second-factor/passkey/verify",
  secondFactorTotp: "/second-factor/totp",
  passkeyRegisterOptions: "/passkey/register/options",
  passkeyRegisterVerify: "/passkey/register/verify",
  stepUpEmailRequest: "/step-up/email/request",
  stepUpEmailVerify: "/step-up/email/verify",
  stepUpPasskeyOptions: "/step-up/passkey/options",
  stepUpPasskeyVerify: "/step-up/passkey/verify",
  stepUpTotp: "/step-up/totp",
  oidcBegin: "/oidc/begin",
  oidcCallback: "/oidc/callback",
  session: "/session",
  signOut: "/sign-out",
} as const;

export type AuthRouteName = keyof typeof AUTH_ROUTES;

/**
 * Error codes. They say what the client can do next, never which internal rule fired:
 * - `invalid_request`: the body is not valid JSON of the expected shape.
 * - `invalid_origin`: the `Origin` header is missing or not allowed.
 * - `unsupported_media_type`: a body that is not `application/json`.
 * - `payload_too_large`: the body is larger than the handler accepts.
 * - `not_found`: no such route, or the feature is not configured.
 * - `method_not_allowed`: wrong HTTP method for the route.
 * - `rate_limited`: try again after `retryAfter` seconds.
 * - `invalid_code`: the code is wrong.
 * - `expired`: the code, flow, link or pending sign-in is gone; start again.
 * - `invalid_link`: the sign-in link is not valid.
 * - `invalid_credential`: the passkey ceremony failed.
 * - `invalid_token`: the enrollment token is not valid.
 * - `no_session`: no signed-in session.
 * - `step_up_required`: a fresh step-up is needed first.
 * - `no_passkey`: the account has no passkey for a passkey step-up.
 * - `not_allowed`: the sign-in policy does not allow this method.
 * - `internal_error`: the server failed; nothing about the cause is returned.
 */
export type AuthErrorCode =
  | "invalid_request"
  | "invalid_origin"
  | "unsupported_media_type"
  | "payload_too_large"
  | "not_found"
  | "method_not_allowed"
  | "rate_limited"
  | "invalid_code"
  | "expired"
  | "invalid_link"
  | "invalid_credential"
  | "invalid_token"
  | "no_session"
  | "step_up_required"
  | "no_passkey"
  | "not_allowed"
  | "internal_error";

/** The body of every response with a status of 400 or higher. */
export interface AuthErrorBody {
  error: AuthErrorCode;
  /** Only with `rate_limited`: seconds until a new attempt can succeed. */
  retryAfter?: number;
  /**
   * Only with `rate_limited` from a code check whose lock ended the caller's flow: the flow
   * cookie is cleared, and a new code starts a new flow. Every other limit leaves it out.
   */
  flowEnded?: true;
}

export type SecondFactorMethodName = "passkey" | "totp";
export type StepUpMethodName = "email_otp" | "passkey" | "totp";
export type AuthMethodName = "email_otp" | "passkey" | "oidc" | "totp";

/** What the client learns about its session. It never holds the token. */
export interface SessionInfo {
  accountId: string;
  authMethods: AuthMethodName[];
  createdAt: string;
  expiresAt: string;
  stepUp: { method: StepUpMethodName; at: string } | null;
}

// Request bodies.

export interface EmailRequestBody {
  email: string;
}

export interface CodeBody {
  code: string;
}

export interface LinkTokenBody {
  token: string;
}

export interface PasskeyAssertionBody {
  response: AuthenticationResponseJSON;
}

/** Without `enrollmentToken`, the session cookie is the grant. */
export interface PasskeyRegistrationOptionsBody {
  enrollmentToken?: string;
}

export interface PasskeyRegistrationBody {
  response: RegistrationResponseJSON;
  enrollmentToken?: string;
}

export interface OidcBeginBody {
  provider: string;
  loginHint?: string;
}

// Response bodies.

/** The answer to a code or link request: the same for every address. */
export interface MailSentResponse {
  status: "code_sent" | "link_sent";
  expiresAt: string;
  resendAfter: string;
}

export type SignInResponse =
  | { status: "signed_in"; session: SessionInfo }
  | { status: "second_factor_required"; methods: SecondFactorMethodName[]; expiresAt: string }
  | {
      status: "second_factor_unavailable";
      reason: "enrolment_required" | "method_not_allowed";
    };

export type LinkInspectResponse =
  | { status: "valid"; email: string; expiresAt: string }
  | { status: "invalid" };

export interface PasskeyRequestOptionsResponse {
  options: PasskeyRequestOptions;
}

export interface PasskeyCreationOptionsResponse {
  options: PasskeyCreationOptions;
}

export interface PasskeyRegisteredResponse {
  status: "registered";
  credentialId: string;
}

export interface StepUpGrantedResponse {
  status: "granted";
  session: SessionInfo;
}

export interface OidcBeginResponse {
  authorizationUrl: string;
}

export type SessionResponse =
  | { status: "signed_in"; session: SessionInfo }
  | { status: "signed_out" };

export interface SignedOutResponse {
  status: "signed_out";
}

/** Error codes that the OIDC callback puts into the `error` query parameter of `errorUrl`. */
export type OidcCallbackError = "oidc_failed" | "oidc_refused" | "second_factor_unavailable";
