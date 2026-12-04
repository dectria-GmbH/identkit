import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";

// The screens in this app are the files that `pnpm registry:add` installed from the registry
// build. If they drift apart, the example no longer shows what a consumer gets.

const APP = join(import.meta.dirname, "..");
const BUILT = join(APP, "..", "..", "registry", "dist", "r");

interface BuiltItem {
  name: string;
  files: { target: string; content: string }[];
}

const items = readdirSync(BUILT)
  .filter((name) => name.endsWith(".json") && name !== "registry.json")
  .map((name) => JSON.parse(readFileSync(join(BUILT, name), "utf8")) as BuiltItem);

/** `@components/identkit/x.tsx` is `components/identkit/x.tsx` with this app's aliases. */
const installed = (target: string) => join(APP, target.replace(/^@(components|lib)\//, "$1/"));

describe("registry sync", () => {
  it("finds the built items", () => {
    expect(items.map((item) => item.name).sort()).toEqual([
      "email-code-sign-in",
      "identkit-core",
      "link-sign-in",
      "passkey-enrollment",
      "passkey-sign-in",
      "second-factor",
      "step-up-dialog",
    ]);
  });

  it.each(items.flatMap((item) => item.files.map((file) => [file.target, file] as const)))(
    "installed %s matches the registry build",
    (_, file) => {
      expect(readFileSync(installed(file.target), "utf8")).toBe(file.content);
    },
  );
});
