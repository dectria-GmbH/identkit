import { cleanup } from "@testing-library/react";
import { afterEach, expect } from "vitest";
import { liveFixtures, secretsOf } from "./harness.js";
import { renders } from "./track.js";
import { uninstallFakeWebAuthn } from "./webauthn-fake.js";

/**
 * After every test: unmount, then scan each serialised hook state of the test for every
 * secret that its fixtures handed out. A long secret must not appear anywhere; a short code
 * must not appear as a JSON string value.
 */
afterEach(() => {
  cleanup();
  uninstallFakeWebAuthn();
  const seen = renders.splice(0);
  const fixtures = liveFixtures.splice(0);
  for (const f of fixtures) {
    const { substrings, values } = secretsOf(f);
    for (const state of seen) {
      for (const secret of substrings) expect(state).not.toContain(secret);
      for (const value of values) expect(state).not.toContain(JSON.stringify(value));
    }
  }
});
