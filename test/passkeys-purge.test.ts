import { describe, expect, it } from "vitest";
import {
  createMemoryStore,
  InvalidArgumentError,
  NotConfiguredError,
  type IdentkitStore,
} from "../src/index.js";
import { setup, testConfig } from "./helpers.js";

const TTL = testConfig.webauthn.challengeTtlSeconds;
const GRACE = 300;

/** Starts `count` passkey sign-ins that nobody finishes. */
async function abandonSignIns(t: ReturnType<typeof setup>, count: number) {
  for (let i = 0; i < count; i += 1) await t.ik.passkeys.startSignIn();
}

describe("passkeys.purge", () => {
  it("deletes sign-in challenges five minutes after they expired, never a live one", async () => {
    const t = setup();
    await t.userWithPasskey("person@example.org");
    await abandonSignIns(t, 3);

    t.clock.advanceSeconds(TTL + GRACE);
    expect(await t.ik.passkeys.purge()).toBe(0);
    t.clock.advanceSeconds(1);
    const { options } = await t.ik.passkeys.startSignIn();
    expect(await t.ik.passkeys.purge()).toBe(3);
    expect(await t.ik.passkeys.purge()).toBe(0);

    const result = await t.ik.passkeys.finishSignIn(t.authenticator.assert(options));
    expect(result.status).toBe("signed_in");
  });

  it("deletes challenges of other purposes too", async () => {
    const t = setup();
    const user = await t.userWithPasskey("person@example.org");
    expect((await t.ik.stepUp.startPasskey(user.token)).status).toBe("ok");
    t.clock.advanceSeconds(TTL + GRACE + 1);
    expect(await t.ik.passkeys.purge()).toBe(1);
  });

  it("deletes at most limit challenges and refuses an invalid limit", async () => {
    const t = setup();
    await abandonSignIns(t, 3);
    t.clock.advanceSeconds(TTL + GRACE + 1);
    expect(await t.ik.passkeys.purge({ limit: 2 })).toBe(2);
    expect(await t.ik.passkeys.purge({ limit: 2 })).toBe(1);
    for (const limit of [0, 10_001, 1.5, "2"]) {
      await expect(t.ik.passkeys.purge({ limit: limit as number })).rejects.toThrow(
        InvalidArgumentError,
      );
    }
    await expect(t.ik.passkeys.purge("all" as never)).rejects.toThrow(InvalidArgumentError);
  });

  it("error: a store without challenges.purge still signs in, and purge names the gap", async () => {
    const memory = createMemoryStore();
    // The challenges member as a store of 0.9.0 writes it.
    const challenges: IdentkitStore["challenges"] = {
      insert: (challenge) => memory.challenges.insert(challenge),
      consumeByDigest: (digest, purpose) => memory.challenges.consumeByDigest(digest, purpose),
    };
    const store: IdentkitStore = { ...memory, challenges };
    const t = setup({ store });
    await t.userWithPasskey("person@example.org");
    const { options } = await t.ik.passkeys.startSignIn();
    expect((await t.ik.passkeys.finishSignIn(t.authenticator.assert(options))).status).toBe(
      "signed_in",
    );
    await expect(t.ik.passkeys.purge()).rejects.toThrow(
      new NotConfiguredError("store.challenges.purge"),
    );
  });
});
