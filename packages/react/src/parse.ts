/**
 * Reads each answer of the handler into its contract type. A reader copies only the fields
 * that the contract names, so a field that the contract does not name, a token for example,
 * never reaches the caller. A reader returns null for a shape that the contract does not allow.
 */
import type {
  AuthErrorCode,
  AuthMethodName,
  LinkInspectResponse,
  MailSentResponse,
  OidcBeginResponse,
  PasskeyCreationOptionsResponse,
  PasskeyRegisteredResponse,
  PasskeyRequestOptionsResponse,
  SecondFactorMethodName,
  SessionInfo,
  SessionResponse,
  SignedOutResponse,
  SignInResponse,
  StepUpGrantedResponse,
  StepUpMethodName,
} from "@identkit/web/contract";
import type { CreationOptionsJSON, RequestOptionsJSON } from "./types.js";

export type Reader<T> = (json: unknown) => T | null;

type Json = Record<string, unknown>;

export function isRecord(value: unknown): value is Json {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

export function text(value: unknown): string | null {
  return typeof value === "string" ? value : null;
}

function oneOf<T extends string>(value: unknown, allowed: readonly T[]): T | null {
  return allowed.find((candidate) => candidate === value) ?? null;
}

/** Every item read by `item`, or null if one item fails. */
function listOf<T>(value: unknown, item: Reader<T>): T[] | null {
  if (!Array.isArray(value)) return null;
  const items: T[] = [];
  for (const entry of value) {
    const read = item(entry);
    if (read === null) return null;
    items.push(read);
  }
  return items;
}

/** `{ key: value }` if the value is present, else `{}`, for `exactOptionalPropertyTypes`. */
function optional<K extends string, T>(key: K, value: T | null | undefined): { [P in K]?: T } {
  const result: { [P in K]?: T } = {};
  if (value !== null && value !== undefined) result[key] = value;
  return result;
}

/**
 * The keys of a record that names every value of a union once. `satisfies Record<Union, true>`
 * at each call fails the build when the contract adds a value that the list lacks.
 */
function keysOf<T extends string>(record: Record<T, true>): readonly T[] {
  return Object.keys(record).filter((key): key is T => Object.hasOwn(record, key));
}

const AUTH_METHODS = keysOf({
  email_otp: true,
  passkey: true,
  oidc: true,
  totp: true,
} satisfies Record<AuthMethodName, true>);
const STEP_UP_METHODS = keysOf({
  email_otp: true,
  passkey: true,
  totp: true,
} satisfies Record<StepUpMethodName, true>);
const SECOND_FACTORS = keysOf({
  passkey: true,
  totp: true,
} satisfies Record<SecondFactorMethodName, true>);

export const ERROR_CODES = keysOf({
  invalid_request: true,
  invalid_origin: true,
  unsupported_media_type: true,
  payload_too_large: true,
  not_found: true,
  method_not_allowed: true,
  rate_limited: true,
  invalid_code: true,
  expired: true,
  invalid_link: true,
  invalid_credential: true,
  invalid_token: true,
  no_session: true,
  step_up_required: true,
  no_passkey: true,
  not_allowed: true,
  internal_error: true,
} satisfies Record<AuthErrorCode, true>);

function readStepUp(value: unknown): SessionInfo["stepUp"] | undefined {
  if (value === null) return null;
  if (!isRecord(value)) return undefined;
  const method = oneOf(value.method, STEP_UP_METHODS);
  const at = text(value.at);
  return method === null || at === null ? undefined : { method, at };
}

export const readSessionInfo: Reader<SessionInfo> = (json) => {
  if (!isRecord(json)) return null;
  const accountId = text(json.accountId);
  const authMethods = listOf(json.authMethods, (m) => oneOf(m, AUTH_METHODS));
  const createdAt = text(json.createdAt);
  const expiresAt = text(json.expiresAt);
  const stepUp = readStepUp(json.stepUp);
  if (accountId === null || authMethods === null || createdAt === null || expiresAt === null) {
    return null;
  }
  if (stepUp === undefined) return null;
  return { accountId, authMethods, createdAt, expiresAt, stepUp };
};

/** The answer of a mail request. `status` is the one that the route sends. */
export function readMailSent(status: MailSentResponse["status"]): Reader<MailSentResponse> {
  return (json) => {
    if (!isRecord(json) || json.status !== status) return null;
    const expiresAt = text(json.expiresAt);
    const resendAfter = text(json.resendAfter);
    if (expiresAt === null || resendAfter === null) return null;
    return { status, expiresAt, resendAfter };
  };
}

export const readSignIn: Reader<SignInResponse> = (json) => {
  if (!isRecord(json)) return null;
  switch (json.status) {
    case "signed_in": {
      const session = readSessionInfo(json.session);
      return session === null ? null : { status: "signed_in", session };
    }
    case "second_factor_required": {
      const methods = listOf(json.methods, (m) => oneOf(m, SECOND_FACTORS));
      const expiresAt = text(json.expiresAt);
      if (methods === null || expiresAt === null) return null;
      return { status: "second_factor_required", methods, expiresAt };
    }
    case "second_factor_unavailable": {
      const reason = oneOf(json.reason, ["enrolment_required", "method_not_allowed"] as const);
      return reason === null ? null : { status: "second_factor_unavailable", reason };
    }
    default:
      return null;
  }
};

export const readLinkInspect: Reader<LinkInspectResponse> = (json) => {
  if (!isRecord(json)) return null;
  if (json.status === "invalid") return { status: "invalid" };
  const email = text(json.email);
  const expiresAt = text(json.expiresAt);
  if (json.status !== "valid" || email === null || expiresAt === null) return null;
  return { status: "valid", email, expiresAt };
};

type Descriptor = NonNullable<RequestOptionsJSON["allowCredentials"]>[number];

const readDescriptor: Reader<Descriptor> = (json) => {
  if (!isRecord(json)) return null;
  const id = text(json.id);
  const type = text(json.type);
  if (id === null || type === null) return null;
  const transports = json.transports === undefined ? undefined : listOf(json.transports, text);
  if (transports === null) return null;
  return { id, type, ...optional("transports", transports) };
};

/** Copies the extension inputs as they are: they are public data of the ceremony. */
function readExtensions(value: unknown): object | undefined {
  return isRecord(value) ? { ...value } : undefined;
}

function readNumber(value: unknown): number | undefined {
  return typeof value === "number" && Number.isFinite(value) ? value : undefined;
}

const readRequestOptions: Reader<RequestOptionsJSON> = (json) => {
  if (!isRecord(json)) return null;
  const challenge = text(json.challenge);
  if (challenge === null) return null;
  const allowCredentials =
    json.allowCredentials === undefined ? undefined : listOf(json.allowCredentials, readDescriptor);
  if (allowCredentials === null) return null;
  return {
    challenge,
    ...optional("timeout", readNumber(json.timeout)),
    ...optional("rpId", text(json.rpId)),
    ...optional("allowCredentials", allowCredentials),
    ...optional("userVerification", text(json.userVerification)),
    ...optional("extensions", readExtensions(json.extensions)),
  };
};

type CredentialParameter = CreationOptionsJSON["pubKeyCredParams"][number];

const readParameter: Reader<CredentialParameter> = (json) => {
  if (!isRecord(json)) return null;
  const type = text(json.type);
  const alg = readNumber(json.alg);
  return type === null || alg === undefined ? null : { type, alg };
};

type Selection = NonNullable<CreationOptionsJSON["authenticatorSelection"]>;

function readSelection(value: unknown): Selection | undefined {
  if (!isRecord(value)) return undefined;
  return {
    ...optional("authenticatorAttachment", text(value.authenticatorAttachment)),
    ...optional(
      "requireResidentKey",
      typeof value.requireResidentKey === "boolean" ? value.requireResidentKey : null,
    ),
    ...optional("residentKey", text(value.residentKey)),
    ...optional("userVerification", text(value.userVerification)),
  };
}

const readCreationOptions: Reader<CreationOptionsJSON> = (json) => {
  if (!isRecord(json) || !isRecord(json.rp) || !isRecord(json.user)) return null;
  const rpName = text(json.rp.name);
  const user = {
    id: text(json.user.id),
    name: text(json.user.name),
    displayName: text(json.user.displayName),
  };
  const challenge = text(json.challenge);
  const pubKeyCredParams = listOf(json.pubKeyCredParams, readParameter);
  const excludeCredentials =
    json.excludeCredentials === undefined
      ? undefined
      : listOf(json.excludeCredentials, readDescriptor);
  if (
    rpName === null ||
    user.id === null ||
    user.name === null ||
    user.displayName === null ||
    challenge === null ||
    pubKeyCredParams === null ||
    excludeCredentials === null
  ) {
    return null;
  }
  return {
    rp: { name: rpName, ...optional("id", text(json.rp.id)) },
    user: { id: user.id, name: user.name, displayName: user.displayName },
    challenge,
    pubKeyCredParams,
    ...optional("timeout", readNumber(json.timeout)),
    ...optional("excludeCredentials", excludeCredentials),
    ...optional("authenticatorSelection", readSelection(json.authenticatorSelection)),
    ...optional("attestation", text(json.attestation)),
    ...optional("extensions", readExtensions(json.extensions)),
  };
};

export const readRequestOptionsResponse: Reader<PasskeyRequestOptionsResponse> = (json) => {
  if (!isRecord(json)) return null;
  const options = readRequestOptions(json.options);
  return options === null ? null : { options };
};

export const readCreationOptionsResponse: Reader<PasskeyCreationOptionsResponse> = (json) => {
  if (!isRecord(json)) return null;
  const options = readCreationOptions(json.options);
  return options === null ? null : { options };
};

export const readRegistered: Reader<PasskeyRegisteredResponse> = (json) => {
  if (!isRecord(json) || json.status !== "registered") return null;
  const credentialId = text(json.credentialId);
  return credentialId === null ? null : { status: "registered", credentialId };
};

export const readStepUpGranted: Reader<StepUpGrantedResponse> = (json) => {
  if (!isRecord(json) || json.status !== "granted") return null;
  const session = readSessionInfo(json.session);
  return session === null ? null : { status: "granted", session };
};

export const readOidcBegin: Reader<OidcBeginResponse> = (json) => {
  if (!isRecord(json)) return null;
  const authorizationUrl = text(json.authorizationUrl);
  return authorizationUrl === null ? null : { authorizationUrl };
};

export const readSession: Reader<SessionResponse> = (json) => {
  if (!isRecord(json)) return null;
  if (json.status === "signed_out") return { status: "signed_out" };
  if (json.status !== "signed_in") return null;
  const session = readSessionInfo(json.session);
  return session === null ? null : { status: "signed_in", session };
};

export const readSignedOut: Reader<SignedOutResponse> = (json) =>
  isRecord(json) && json.status === "signed_out" ? { status: "signed_out" } : null;

/** The error code of an error answer, or null if the body is not the contract's error shape. */
export function readErrorCode(json: unknown): AuthErrorCode | null {
  return isRecord(json) ? oneOf(json.error, ERROR_CODES) : null;
}

/** True if a `rate_limited` body says that the lock ended the flow of a code check. */
export function readFlowEnded(json: unknown): boolean {
  return isRecord(json) && json.flowEnded === true;
}

/** Seconds from the body, else from the `Retry-After` header, else null. */
export function readRetryAfter(json: unknown, header: string | null): number | null {
  const fromBody = isRecord(json) ? readNumber(json.retryAfter) : undefined;
  if (fromBody !== undefined && fromBody >= 0) return Math.ceil(fromBody);
  if (header !== null && /^\d+$/.test(header.trim())) return Number(header.trim());
  return null;
}
