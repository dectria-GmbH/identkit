import type { SoftwareAuthenticator } from "../../src/testing/index.js";

const b64 = (data: BufferSource): string =>
  Buffer.from(
    ArrayBuffer.isView(data)
      ? new Uint8Array(data.buffer, data.byteOffset, data.byteLength)
      : new Uint8Array(data),
  ).toString("base64url");
const bytes = (value: string): ArrayBuffer => {
  const buffer = Buffer.from(value, "base64url");
  return buffer.buffer.slice(buffer.byteOffset, buffer.byteOffset + buffer.byteLength);
};

/** What `parse...FromJSON` returns in the fake: the JSON, kept for the authenticator. */
const JSON_OPTIONS = Symbol("json options");
type Parsed = { [JSON_OPTIONS]: unknown };

type AssertInput = Parameters<SoftwareAuthenticator["assert"]>[0];
type RegisterInput = Parameters<SoftwareAuthenticator["register"]>[0];

export interface FakeWebAuthnOptions {
  /** The browser has `parse...FromJSON` and `toJSON` (default true). */
  jsonHelpers?: boolean;
  /** `isConditionalMediationAvailable()` answers this (default true). */
  conditional?: boolean;
  /**
   * The browser refuses every conditional request at once with an error of this name. Headless
   * Chromium does so with `NotSupportedError`, although it reports conditional mediation.
   */
  refuseConditional?: string;
}

export interface CeremonyCall {
  mediation: string | undefined;
  signal: AbortSignal | undefined;
}

/**
 * A browser's WebAuthn in front of identkit's software authenticator. A conditional request
 * waits until `pickPasskey()` (the person picks a passkey from autofill) or until its signal
 * aborts. Like a browser, it refuses a second request while a conditional one is pending.
 */
export function installFakeWebAuthn(
  authenticator: SoftwareAuthenticator,
  options: FakeWebAuthnOptions = {},
) {
  const jsonHelpers = options.jsonHelpers ?? true;
  const gets: CeremonyCall[] = [];
  const creates: CeremonyCall[] = [];
  let pending: { pick: () => void } | null = null;
  let cancelNext = false;

  function requestJSON(publicKey: PublicKeyCredentialRequestOptions | Parsed): AssertInput {
    if (JSON_OPTIONS in publicKey) return publicKey[JSON_OPTIONS] as AssertInput;
    return {
      challenge: b64(publicKey.challenge),
      ...(publicKey.rpId === undefined ? {} : { rpId: publicKey.rpId }),
      ...(publicKey.userVerification === undefined
        ? {}
        : { userVerification: publicKey.userVerification }),
      ...(publicKey.allowCredentials === undefined
        ? {}
        : {
            allowCredentials: publicKey.allowCredentials.map((d) => ({
              id: b64(d.id),
              type: d.type,
            })),
          }),
    };
  }

  function creationJSON(publicKey: PublicKeyCredentialCreationOptions | Parsed): RegisterInput {
    if (JSON_OPTIONS in publicKey) return publicKey[JSON_OPTIONS] as RegisterInput;
    return {
      rp: publicKey.rp,
      user: { ...publicKey.user, id: b64(publicKey.user.id) },
      challenge: b64(publicKey.challenge),
      pubKeyCredParams: publicKey.pubKeyCredParams,
      excludeCredentials: (publicKey.excludeCredentials ?? []).map((d) => ({
        id: b64(d.id),
        type: d.type,
      })),
    };
  }

  /** The credential as a browser returns it: with `toJSON`, or with buffers only. */
  function credential(json: {
    id: string;
    rawId: string;
    response: Record<string, unknown>;
    authenticatorAttachment?: string;
  }) {
    const common = {
      id: json.id,
      rawId: bytes(json.rawId),
      type: "public-key",
      authenticatorAttachment: json.authenticatorAttachment ?? null,
      getClientExtensionResults: () => ({}),
    };
    if (jsonHelpers) return { ...common, response: {}, toJSON: () => json };
    const r = json.response;
    const buffer = (key: string) => (typeof r[key] === "string" ? bytes(r[key]) : undefined);
    const response =
      r.attestationObject === undefined
        ? {
            clientDataJSON: buffer("clientDataJSON"),
            authenticatorData: buffer("authenticatorData"),
            signature: buffer("signature"),
            userHandle: buffer("userHandle") ?? null,
          }
        : {
            clientDataJSON: buffer("clientDataJSON"),
            attestationObject: buffer("attestationObject"),
            getTransports: () => r.transports ?? [],
            getPublicKeyAlgorithm: () => r.publicKeyAlgorithm ?? -7,
            getPublicKey: () => buffer("publicKey") ?? null,
            getAuthenticatorData: () => buffer("authenticatorData"),
          };
    return { ...common, response };
  }

  const aborted = () => new DOMException("The operation was aborted.", "AbortError");

  const container = {
    get(
      init: CredentialRequestOptions & { publicKey: PublicKeyCredentialRequestOptions | Parsed },
    ) {
      const { signal, mediation } = init;
      gets.push({ mediation, signal });
      if (signal?.aborted === true) return Promise.reject(aborted());
      if (pending !== null) {
        return Promise.reject(
          new DOMException("A request is already pending.", "InvalidStateError"),
        );
      }
      const json = requestJSON(init.publicKey);
      if (mediation === "conditional" && options.refuseConditional !== undefined) {
        return Promise.reject(new DOMException("Not supported.", options.refuseConditional));
      }
      if (mediation === "conditional") {
        return new Promise((resolve, reject) => {
          const entry = { pick: () => resolve(credential(authenticator.assert(json))) };
          pending = entry;
          signal?.addEventListener("abort", () => {
            if (pending === entry) pending = null;
            reject(aborted());
          });
        });
      }
      if (cancelNext) {
        cancelNext = false;
        return Promise.reject(new DOMException("Not allowed.", "NotAllowedError"));
      }
      return Promise.resolve(credential(authenticator.assert(json)));
    },
    create(
      init: CredentialCreationOptions & { publicKey: PublicKeyCredentialCreationOptions | Parsed },
    ) {
      creates.push({ mediation: undefined, signal: init.signal });
      if (init.signal?.aborted === true) return Promise.reject(aborted());
      if (cancelNext) {
        cancelNext = false;
        return Promise.reject(new DOMException("Not allowed.", "NotAllowedError"));
      }
      return Promise.resolve(credential(authenticator.register(creationJSON(init.publicKey))));
    },
  };

  const PublicKeyCredential = Object.assign(function PublicKeyCredential() {}, {
    isConditionalMediationAvailable: () => Promise.resolve(options.conditional ?? true),
    ...(jsonHelpers
      ? {
          parseRequestOptionsFromJSON: (json: unknown): Parsed => ({ [JSON_OPTIONS]: json }),
          parseCreationOptionsFromJSON: (json: unknown): Parsed => ({ [JSON_OPTIONS]: json }),
        }
      : {}),
  });
  Object.defineProperty(globalThis, "PublicKeyCredential", {
    value: PublicKeyCredential,
    configurable: true,
    writable: true,
  });
  Object.defineProperty(globalThis.navigator, "credentials", {
    value: container,
    configurable: true,
  });

  return {
    gets,
    creates,
    /** True while a conditional request waits for the person. */
    get autofillPending(): boolean {
      return pending !== null;
    },
    /** The person picks a passkey from the autofill list. */
    pickPasskey(): void {
      if (pending === null) throw new Error("no conditional request pending");
      const entry = pending;
      pending = null;
      entry.pick();
    },
    /** The person closes the next dialog. */
    cancelNext(): void {
      cancelNext = true;
    },
  };
}

/** Removes the fake: the browser then has no WebAuthn. */
export function uninstallFakeWebAuthn(): void {
  Reflect.deleteProperty(globalThis, "PublicKeyCredential");
  Reflect.deleteProperty(globalThis.navigator, "credentials");
}

export type FakeWebAuthn = ReturnType<typeof installFakeWebAuthn>;
