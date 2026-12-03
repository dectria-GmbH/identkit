import { z } from "zod";

// `exactOptional`: a missing field stays missing, as `exactOptionalPropertyTypes` asks of the
// identkit types that receive these values.

/** A base64url field of a WebAuthn response. The body cap bounds the total. */
const base64Url = z
  .string()
  .regex(/^[A-Za-z0-9_-]*$/)
  .max(8192);

const extensionResults = z.record(z.string(), z.unknown());

/** `PublicKeyCredential.toJSON()` of an assertion. Unknown fields are dropped. */
const assertion = z.object({
  id: base64Url.min(1),
  rawId: base64Url.min(1),
  type: z.literal("public-key"),
  response: z.object({
    clientDataJSON: base64Url,
    authenticatorData: base64Url,
    signature: base64Url,
    userHandle: base64Url.exactOptional(),
  }),
  authenticatorAttachment: z.string().max(32).exactOptional(),
  clientExtensionResults: extensionResults,
});

/** `PublicKeyCredential.toJSON()` of a registration. Unknown fields are dropped. */
const registration = z.object({
  id: base64Url.min(1),
  rawId: base64Url.min(1),
  type: z.literal("public-key"),
  response: z.object({
    clientDataJSON: base64Url,
    attestationObject: base64Url,
    authenticatorData: base64Url.exactOptional(),
    transports: z.array(z.string().max(32)).max(16).exactOptional(),
    publicKeyAlgorithm: z.number().int().exactOptional(),
    publicKey: base64Url.exactOptional(),
  }),
  authenticatorAttachment: z.string().max(32).exactOptional(),
  clientExtensionResults: extensionResults,
});

/** identkit normalizes and checks the address; this only bounds it. */
const email = z.string().min(1).max(320);
const code = z.string().min(1).max(64);
const token = z.string().min(1).max(1024);

export const emptyBody = z.object({});
export const emailBody = z.object({ email });
export const codeBody = z.object({ code });
export const linkTokenBody = z.object({ token });
export const assertionBody = z.object({ response: assertion });
export const registrationOptionsBody = z.object({ enrollmentToken: token.exactOptional() });
export const registrationBody = z.object({
  response: registration,
  enrollmentToken: token.exactOptional(),
});
export const oidcBeginBody = z.object({
  provider: z.string().min(1).max(64),
  loginHint: z.string().min(1).max(256).exactOptional(),
});
