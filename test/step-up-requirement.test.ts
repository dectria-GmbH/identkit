import { describe, expect, it } from "vitest";
import { InvalidArgumentError, type StepUpMethod } from "../src/index.js";
import { randomToken } from "../src/crypto.js";
import { setup, testConfig } from "./helpers.js";

const stepUpRequired = { ok: false, reason: "step_up_required" };

describe("sessions.requireStepUp options", () => {
  it("rule: maxAgeSeconds shortens the step-up window for one call", async () => {
    const t = setup();
    const { token } = await t.signIn("person@example.org");
    t.clock.advanceSeconds(59);
    expect((await t.ik.sessions.requireStepUp(token, { maxAgeSeconds: 60 })).ok).toBe(true);
    t.clock.advanceSeconds(1);
    expect(await t.ik.sessions.requireStepUp(token, { maxAgeSeconds: 60 })).toEqual(stepUpRequired);
    // Without the option the configured window applies.
    expect((await t.ik.sessions.requireStepUp(token)).ok).toBe(true);
  });

  it("rule: maxAgeSeconds never lengthens the configured window", async () => {
    const t = setup();
    const { token } = await t.signIn("person@example.org");
    t.clock.advanceSeconds(testConfig.stepUp.validitySeconds);
    expect(await t.ik.sessions.requireStepUp(token, { maxAgeSeconds: 3600 })).toEqual(
      stepUpRequired,
    );
  });

  it("error: maxAgeSeconds not an integer from 1 to 3600 throws, before any read", async () => {
    const t = setup();
    const { token } = await t.signIn("person@example.org");
    for (const maxAgeSeconds of [
      0,
      -0,
      -1,
      3601,
      1.5,
      Number.NaN,
      Infinity,
      -Infinity,
      "60",
      null,
      new Number(60),
    ]) {
      for (const candidate of [token, randomToken()]) {
        await expect(
          t.ik.sessions.requireStepUp(candidate, { maxAgeSeconds } as { maxAgeSeconds: number }),
          String(maxAgeSeconds),
        ).rejects.toThrow(InvalidArgumentError);
      }
    }
    expect((await t.ik.sessions.requireStepUp(token, { maxAgeSeconds: 1 })).ok).toBe(true);
    expect((await t.ik.sessions.requireStepUp(token, { maxAgeSeconds: 3600 })).ok).toBe(true);
  });

  it("rule: the method per request narrows the policy's stepUpMethods", async () => {
    const t = setup();
    const { token } = await t.signIn("person@example.org");
    // The step-up method an operator set for this tenant, for example.
    const tenantMethod: StepUpMethod = "passkey";
    expect(await t.ik.sessions.requireStepUp(token, { methods: [tenantMethod] })).toEqual(
      stepUpRequired,
    );
    expect((await t.ik.sessions.requireStepUp(token, { methods: ["email_otp"] })).ok).toBe(true);
  });

  it(
    "rule: a passkey requirement without an enrolled passkey answers step_up_required; " +
      "e-mail code step-up, registration and passkey step-up then satisfy it",
    async () => {
      const t = setup();
      const signedIn = await t.signIn("person@example.org");
      t.clock.advanceSeconds(testConfig.stepUp.validitySeconds);
      const passkeyOnly = { methods: ["passkey" as const] };
      expect(await t.ik.sessions.requireStepUp(signedIn.token, passkeyOnly)).toEqual(
        stepUpRequired,
      );
      expect(await t.ik.stepUp.startPasskey(signedIn.token)).toEqual({
        status: "denied",
        reason: "no_passkey",
      });

      const requested = await t.ik.stepUp.requestEmailCode(signedIn.token);
      if (requested.status !== "sent") throw new Error(requested.status);
      const byCode = await t.ik.stepUp.verifyEmailCode(signedIn.token, {
        flowId: requested.flowId,
        code: t.mail.last()?.code ?? "",
      });
      if (byCode.status !== "granted") throw new Error(byCode.status);
      // A fresh e-mail code step-up allows the first passkey, not the passkey requirement.
      expect(await t.ik.sessions.requireStepUp(byCode.token, passkeyOnly)).toEqual(stepUpRequired);
      await t.registerPasskey(byCode.token);

      const start = await t.ik.stepUp.startPasskey(byCode.token);
      if (start.status !== "ok") throw new Error(start.reason);
      const granted = await t.ik.stepUp.finishPasskey(
        byCode.token,
        t.authenticator.assert(start.options),
      );
      if (granted.status !== "granted") throw new Error(granted.status);
      expect((await t.ik.sessions.requireStepUp(granted.token, passkeyOnly)).ok).toBe(true);
    },
  );
});
