import { fileURLToPath } from "node:url";
import { defineConfig } from "vitest/config";

export default defineConfig({
  resolve: {
    // The items import as a consumer app does: `@/components/...` and `@/lib/...`.
    alias: { "@": fileURLToPath(new URL("./src", import.meta.url)) },
  },
  test: {
    include: ["test/**/*.test.{ts,tsx}"],
    setupFiles: ["test/setup.ts"],
    environment: "jsdom",
    environmentOptions: { jsdom: { url: "https://portal.example/sign-in" } },
  },
});
