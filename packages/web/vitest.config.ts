import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    include: ["test/**/*.test.ts"],
    // A flow test signs with real keys several times; on a busy machine that takes seconds.
    testTimeout: 20_000,
  },
});
