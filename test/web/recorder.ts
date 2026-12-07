import type { Identkit } from "../../src/index.js";

/** Every call that the handler may make, as `service.method`. */
export const USER_CALLS = new Set([
  "emailSignIn.requestCode",
  "emailSignIn.verifyCode",
  "emailSignIn.requestLink",
  "emailSignIn.inspectLink",
  "emailSignIn.redeemLink",
  "passkeys.startSignIn",
  "passkeys.finishSignIn",
  "passkeys.startSecondFactor",
  "passkeys.finishSecondFactor",
  "passkeys.startRegistration",
  "passkeys.finishRegistration",
  "totp.verifySecondFactor",
  "stepUp.requestEmailCode",
  "stepUp.verifyEmailCode",
  "stepUp.startPasskey",
  "stepUp.finishPasskey",
  "stepUp.verifyTotp",
  "oidc.begin",
  "oidc.finish",
  "sessions.validate",
  "sessions.revoke",
]);

/** Result fields that hold a secret the browser must never read. */
const SECRET_FIELDS = new Set(["token", "pendingToken", "transaction", "flowId"]);

function collectSecrets(value: unknown, into: Set<string>): void {
  if (value === null || typeof value !== "object") return;
  for (const [key, field] of Object.entries(value)) {
    if (SECRET_FIELDS.has(key) && typeof field === "string") into.add(field);
    else collectSecrets(field, into);
  }
}

/**
 * Records every identkit service call as `service.method`, and collects every secret in a result
 * (session token, pending token, flow id, OIDC transaction). Pass `wrap` to the fixture.
 */
export function recordCalls() {
  const calls: string[] = [];
  const secrets = new Set<string>();
  const wrap = (identkit: Identkit): Identkit =>
    new Proxy(identkit, {
      get(target, serviceName) {
        const service: unknown = Reflect.get(target, serviceName);
        if (service === null || typeof service !== "object") return service;
        return new Proxy(service, {
          get(inner, methodName) {
            const member: unknown = Reflect.get(inner, methodName);
            if (typeof member !== "function") return member;
            return async (...args: unknown[]) => {
              calls.push(`${String(serviceName)}.${String(methodName)}`);
              const result: unknown = await Reflect.apply(member, inner, args);
              collectSecrets(result, secrets);
              return result;
            };
          },
        });
      },
    });
  return { wrap, calls, secrets };
}
