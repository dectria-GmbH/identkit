import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    include: ["test/**/*.test.ts"],
    setupFiles: ["test/setup.ts"],
    environment: "jsdom",
    // The page origin of the tests. The client resolves its relative base URL against it.
    environmentOptions: { jsdom: { url: "https://portal.example/sign-in" } },
    // A flow test signs with real keys several times; on a busy machine that takes seconds.
    testTimeout: 20_000,
  },
});
