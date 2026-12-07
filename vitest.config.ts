import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    projects: [
      {
        test: {
          name: "core",
          include: ["test/**/*.test.ts"],
          exclude: ["test/web/**", "test/react/**", "**/node_modules/**"],
        },
      },
      {
        test: {
          name: "web",
          include: ["test/web/**/*.test.ts"],
          // A flow test signs with real keys several times; on a busy machine that takes seconds.
          testTimeout: 20_000,
        },
      },
      {
        test: {
          name: "react",
          include: ["test/react/**/*.test.ts"],
          setupFiles: ["test/react/setup.ts"],
          environment: "jsdom",
          // The page origin of the tests. The client resolves its relative base URL against it.
          environmentOptions: { jsdom: { url: "https://portal.example/sign-in" } },
          testTimeout: 20_000,
        },
      },
    ],
  },
});
