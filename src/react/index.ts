export {
  createAuthClient,
  type AuthClient,
  type AuthClientOptions,
  type CallOptions,
} from "./client.js";
export { AuthClientProvider, useAuthClient, type AuthClientProviderProps } from "./context.js";
export {
  useEmailSignIn,
  useLinkRequest,
  type EmailSignInState,
  type LinkRequestState,
  type MailSent,
  type UseEmailSignIn,
  type UseLinkRequest,
} from "./hooks/email.js";
export {
  isRetryableLinkError,
  useLinkSignIn,
  type LinkSignInState,
  type UseLinkSignIn,
} from "./hooks/link.js";
export {
  useOidcSignIn,
  type OidcSignInOptions,
  type OidcSignInState,
  type UseOidcSignIn,
} from "./hooks/oidc.js";
export {
  usePasskeyEnrollment,
  usePasskeySignIn,
  type PasskeyAutofill,
  type PasskeyEnrollmentOptions,
  type PasskeyEnrollmentState,
  type PasskeySignInOptions,
  type PasskeySignInState,
  type UsePasskeyEnrollment,
  type UsePasskeySignIn,
} from "./hooks/passkey.js";
export {
  useSecondFactor,
  type SecondFactorState,
  type UseSecondFactor,
} from "./hooks/second-factor.js";
export {
  useSession,
  useSignOut,
  type SessionState,
  type SignOutState,
  type UseSession,
  type UseSignOut,
} from "./hooks/session.js";
export { useStepUp, type StepUpState, type UseStepUp } from "./hooks/step-up.js";
export type { AuthClientError, AuthHookError, AuthResult, WebAuthnError } from "./types.js";
export { conditionalMediationAvailable, webAuthnAvailable } from "./webauthn.js";
