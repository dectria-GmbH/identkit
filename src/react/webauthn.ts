/**
 * The passkey ceremonies in the browser. It uses the WebAuthn JSON helpers
 * (`PublicKeyCredential.parseRequestOptionsFromJSON`, `parseCreationOptionsFromJSON` and
 * `toJSON`) where the browser has them, and a small conversion of its own where it does not.
 */
import { fromBase64Url, isBinary, toBase64Url } from "./base64url.js";
import { isRecord, text } from "./parse.js";
import type {
  AssertionJSON,
  CreationOptionsJSON,
  RegistrationJSON,
  RequestOptionsJSON,
  WebAuthnError,
} from "./types.js";

export type CeremonyResult<T> =
  | { ok: true; response: T }
  | { ok: false; error: WebAuthnError | { code: "aborted" } };

/** The static methods that older browsers lack, so each one is checked before use. */
type CredentialStatics = Partial<
  Pick<
    typeof PublicKeyCredential,
    | "isConditionalMediationAvailable"
    | "parseCreationOptionsFromJSON"
    | "parseRequestOptionsFromJSON"
  >
>;

function statics(): CredentialStatics | null {
  const value: unknown = globalThis.PublicKeyCredential;
  return typeof value === "function" ? globalThis.PublicKeyCredential : null;
}

function credentials(): CredentialsContainer | null {
  const navigator: unknown = globalThis.navigator;
  const container: unknown = isRecord(navigator) ? navigator.credentials : undefined;
  return isRecord(container) && typeof container.get === "function"
    ? globalThis.navigator.credentials
    : null;
}

/** True if the browser has WebAuthn. */
export function webAuthnAvailable(): boolean {
  return statics() !== null && credentials() !== null;
}

/** True if the browser offers passkeys in the autofill of a text field. */
export async function conditionalMediationAvailable(): Promise<boolean> {
  const check = statics()?.isConditionalMediationAvailable;
  if (credentials() === null || typeof check !== "function") return false;
  try {
    return await check.call(globalThis.PublicKeyCredential);
  } catch {
    return false;
  }
}

const TRANSPORTS: readonly AuthenticatorTransport[] = ["ble", "hybrid", "internal", "nfc", "usb"];

function transportsOf(values: readonly string[] | undefined): AuthenticatorTransport[] {
  return (values ?? []).flatMap((value) => TRANSPORTS.filter((known) => known === value));
}

type DescriptorJSON = NonNullable<RequestOptionsJSON["allowCredentials"]>[number];

function descriptor(json: DescriptorJSON): PublicKeyCredentialDescriptor | null {
  if (json.type !== "public-key") return null;
  const transports = transportsOf(json.transports);
  return {
    type: "public-key",
    id: fromBase64Url(json.id),
    ...(transports.length > 0 ? { transports } : {}),
  };
}

function descriptors(list: readonly DescriptorJSON[] | undefined): PublicKeyCredentialDescriptor[] {
  return (list ?? []).flatMap((item) => descriptor(item) ?? []);
}

function pick<T extends string>(value: string | undefined, allowed: readonly T[]): T | undefined {
  return allowed.find((candidate) => candidate === value);
}

const REQUIREMENTS = ["discouraged", "preferred", "required"] as const;

/**
 * The extension inputs that the fallback passes on. identkit asks for `credProps` only; an
 * input with binary values (for example `prf`) needs the browser's own JSON helper.
 */
function fallbackExtensions(extensions: object | undefined) {
  if (!isRecord(extensions) || typeof extensions.credProps !== "boolean") return {};
  return { extensions: { credProps: extensions.credProps } };
}

function requestOptions(json: RequestOptionsJSON): PublicKeyCredentialRequestOptions {
  const parse = statics()?.parseRequestOptionsFromJSON;
  if (typeof parse === "function") {
    const allowCredentials = json.allowCredentials
      ?.filter((item) => item.type === "public-key")
      .map((item) => ({
        id: item.id,
        type: item.type,
        ...(item.transports === undefined ? {} : { transports: item.transports }),
      }));
    return parse.call(globalThis.PublicKeyCredential, {
      challenge: json.challenge,
      ...(json.timeout === undefined ? {} : { timeout: json.timeout }),
      ...(json.rpId === undefined ? {} : { rpId: json.rpId }),
      ...(allowCredentials === undefined ? {} : { allowCredentials }),
      ...(json.userVerification === undefined ? {} : { userVerification: json.userVerification }),
      ...(isRecord(json.extensions) ? { extensions: json.extensions } : {}),
    });
  }
  const userVerification = pick(json.userVerification, REQUIREMENTS);
  return {
    challenge: fromBase64Url(json.challenge),
    ...(json.timeout === undefined ? {} : { timeout: json.timeout }),
    ...(json.rpId === undefined ? {} : { rpId: json.rpId }),
    ...(json.allowCredentials === undefined
      ? {}
      : { allowCredentials: descriptors(json.allowCredentials) }),
    ...(userVerification === undefined ? {} : { userVerification }),
    ...fallbackExtensions(json.extensions),
  };
}

function selection(
  json: CreationOptionsJSON["authenticatorSelection"],
): AuthenticatorSelectionCriteria | undefined {
  if (json === undefined) return undefined;
  const attachment = pick(json.authenticatorAttachment, ["platform", "cross-platform"] as const);
  const residentKey = pick(json.residentKey, REQUIREMENTS);
  const userVerification = pick(json.userVerification, REQUIREMENTS);
  return {
    ...(attachment === undefined ? {} : { authenticatorAttachment: attachment }),
    ...(json.requireResidentKey === undefined
      ? {}
      : { requireResidentKey: json.requireResidentKey }),
    ...(residentKey === undefined ? {} : { residentKey }),
    ...(userVerification === undefined ? {} : { userVerification }),
  };
}

function creationOptions(json: CreationOptionsJSON): PublicKeyCredentialCreationOptions {
  const pubKeyCredParams = json.pubKeyCredParams.flatMap((param) =>
    param.type === "public-key" ? [{ type: "public-key" as const, alg: param.alg }] : [],
  );
  const authenticatorSelection = selection(json.authenticatorSelection);
  const attestation = pick(json.attestation, ["direct", "enterprise", "indirect", "none"] as const);
  const parse = statics()?.parseCreationOptionsFromJSON;
  if (typeof parse === "function") {
    const excludeCredentials = json.excludeCredentials
      ?.filter((item) => item.type === "public-key")
      .map((item) => ({
        id: item.id,
        type: item.type,
        ...(item.transports === undefined ? {} : { transports: item.transports }),
      }));
    return parse.call(globalThis.PublicKeyCredential, {
      rp: json.rp,
      user: json.user,
      challenge: json.challenge,
      pubKeyCredParams,
      ...(json.timeout === undefined ? {} : { timeout: json.timeout }),
      ...(excludeCredentials === undefined ? {} : { excludeCredentials }),
      ...(authenticatorSelection === undefined ? {} : { authenticatorSelection }),
      ...(attestation === undefined ? {} : { attestation }),
      ...(isRecord(json.extensions) ? { extensions: json.extensions } : {}),
    });
  }
  return {
    rp: json.rp,
    user: { ...json.user, id: fromBase64Url(json.user.id) },
    challenge: fromBase64Url(json.challenge),
    pubKeyCredParams,
    ...(json.timeout === undefined ? {} : { timeout: json.timeout }),
    ...(json.excludeCredentials === undefined
      ? {}
      : { excludeCredentials: descriptors(json.excludeCredentials) }),
    ...(authenticatorSelection === undefined ? {} : { authenticatorSelection }),
    ...(attestation === undefined ? {} : { attestation }),
    ...fallbackExtensions(json.extensions),
  };
}

/** The shared fields of both JSON forms, from `toJSON()` or from the credential itself. */
interface CredentialJSONBase {
  id: string;
  rawId: string;
  type: "public-key";
  authenticatorAttachment?: string;
  clientExtensionResults: Record<string, unknown>;
}

type CredentialLike = Pick<
  PublicKeyCredential,
  "id" | "rawId" | "type" | "response" | "authenticatorAttachment" | "getClientExtensionResults"
> & { toJSON?: () => unknown };

function isCredential(value: unknown): value is CredentialLike {
  return isRecord(value) && value.type === "public-key" && "rawId" in value && "response" in value;
}

function base(json: Record<string, unknown>): CredentialJSONBase | null {
  const id = text(json.id);
  const rawId = text(json.rawId);
  if (id === null || rawId === null || json.type !== "public-key") return null;
  const attachment = text(json.authenticatorAttachment);
  return {
    id,
    rawId,
    type: "public-key",
    ...(attachment === null ? {} : { authenticatorAttachment: attachment }),
    clientExtensionResults: isRecord(json.clientExtensionResults)
      ? json.clientExtensionResults
      : {},
  };
}

/** The credential's own `toJSON()`, or a JSON form built from its buffers. */
function credentialJSON(credential: CredentialLike): Record<string, unknown> {
  if (typeof credential.toJSON === "function") {
    const json = credential.toJSON();
    return isRecord(json) ? json : {};
  }
  const response: Record<string, unknown> = {};
  const source: unknown = credential.response;
  if (!isRecord(source)) return {};
  for (const key of ["clientDataJSON", "authenticatorData", "signature", "userHandle"]) {
    const value = source[key];
    if (isBinary(value)) {
      response[key] = toBase64Url(value);
    }
  }
  const attestation = source.attestationObject;
  if (isBinary(attestation)) {
    response.attestationObject = toBase64Url(attestation);
    const call = (name: string): unknown => {
      const method = source[name];
      const result: unknown =
        typeof method === "function" ? Reflect.apply(method, source, []) : undefined;
      return result;
    };
    const transports = call("getTransports");
    if (Array.isArray(transports)) response.transports = transports;
    const algorithm = call("getPublicKeyAlgorithm");
    if (typeof algorithm === "number") response.publicKeyAlgorithm = algorithm;
    const publicKey = call("getPublicKey");
    if (isBinary(publicKey)) response.publicKey = toBase64Url(publicKey);
    const authenticatorData = call("getAuthenticatorData");
    if (isBinary(authenticatorData)) {
      response.authenticatorData = toBase64Url(authenticatorData);
    }
  }
  return {
    id: credential.id,
    rawId: toBase64Url(credential.rawId),
    type: credential.type,
    authenticatorAttachment: credential.authenticatorAttachment,
    clientExtensionResults: credential.getClientExtensionResults(),
    response,
  };
}

/** Reads an assertion in the shape that the handler accepts, or null. */
function assertion(json: Record<string, unknown>): AssertionJSON | null {
  const head = base(json);
  if (head === null || !isRecord(json.response)) return null;
  const r = json.response;
  const clientDataJSON = text(r.clientDataJSON);
  const authenticatorData = text(r.authenticatorData);
  const signature = text(r.signature);
  const userHandle = text(r.userHandle);
  if (clientDataJSON === null || authenticatorData === null || signature === null) return null;
  return {
    ...head,
    response: {
      clientDataJSON,
      authenticatorData,
      signature,
      ...(userHandle === null ? {} : { userHandle }),
    },
  };
}

/** Reads a registration in the shape that the handler accepts, or null. */
function registration(json: Record<string, unknown>): RegistrationJSON | null {
  const head = base(json);
  if (head === null || !isRecord(json.response)) return null;
  const r = json.response;
  const clientDataJSON = text(r.clientDataJSON);
  const attestationObject = text(r.attestationObject);
  if (clientDataJSON === null || attestationObject === null) return null;
  const authenticatorData = text(r.authenticatorData);
  const publicKey = text(r.publicKey);
  const transports = Array.isArray(r.transports)
    ? r.transports.filter((item): item is string => typeof item === "string")
    : null;
  return {
    ...head,
    response: {
      clientDataJSON,
      attestationObject,
      ...(authenticatorData === null ? {} : { authenticatorData }),
      ...(transports === null ? {} : { transports }),
      ...(typeof r.publicKeyAlgorithm === "number"
        ? { publicKeyAlgorithm: r.publicKeyAlgorithm }
        : {}),
      ...(publicKey === null ? {} : { publicKey }),
    },
  };
}

function ceremonyError(error: unknown, signal: AbortSignal): CeremonyResult<never> {
  const name =
    typeof error === "object" && error !== null && "name" in error && typeof error.name === "string"
      ? error.name
      : "Error";
  if (signal.aborted || name === "AbortError") return { ok: false, error: { code: "aborted" } };
  if (name === "NotAllowedError") return { ok: false, error: { code: "webauthn_cancelled" } };
  return { ok: false, error: { code: "webauthn_failed", name } };
}

const UNSUPPORTED: CeremonyResult<never> = {
  ok: false,
  error: { code: "webauthn_unsupported" },
};
const INVALID: CeremonyResult<never> = {
  ok: false,
  error: { code: "webauthn_failed", name: "InvalidResponse" },
};

/**
 * Asks the browser for an assertion. With `conditional`, the browser offers the passkeys in
 * the autofill of a field with `autocomplete="username webauthn"` and waits until the person
 * picks one, or until `signal` aborts.
 */
export async function getAssertion(
  options: RequestOptionsJSON,
  init: { signal: AbortSignal; conditional?: boolean },
): Promise<CeremonyResult<AssertionJSON>> {
  const container = credentials();
  if (!webAuthnAvailable() || container === null) return UNSUPPORTED;
  try {
    const credential = await container.get({
      publicKey: requestOptions(options),
      signal: init.signal,
      ...(init.conditional === true ? { mediation: "conditional" as const } : {}),
    });
    if (!isCredential(credential)) return INVALID;
    const response = assertion(credentialJSON(credential));
    return response === null ? INVALID : { ok: true, response };
  } catch (error) {
    return ceremonyError(error, init.signal);
  }
}

/** Asks the browser to create a passkey. */
export async function createCredential(
  options: CreationOptionsJSON,
  init: { signal: AbortSignal },
): Promise<CeremonyResult<RegistrationJSON>> {
  const container = credentials();
  if (!webAuthnAvailable() || container === null) return UNSUPPORTED;
  try {
    const credential = await container.create({
      publicKey: creationOptions(options),
      signal: init.signal,
    });
    if (!isCredential(credential)) return INVALID;
    const response = registration(credentialJSON(credential));
    return response === null ? INVALID : { ok: true, response };
  } catch (error) {
    return ceremonyError(error, init.signal);
  }
}
