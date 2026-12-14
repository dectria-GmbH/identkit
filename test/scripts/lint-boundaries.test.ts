import { spawnSync } from "node:child_process";
import { copyFileSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { afterAll, describe, expect, it } from "vitest";

const dir = mkdtempSync(join(tmpdir(), "identkit-lint-boundaries-"));
afterAll(() => {
  rmSync(dir, { recursive: true, force: true });
});

const oxlint = resolve("node_modules/.bin/oxlint");
let counter = 0;

/** Lints one file with the real blocking config of its package; returns the exit code and text. */
function lint(config: ".oxlintrc.json" | "registry/.oxlintrc.json", file: string, text: string) {
  const root = join(dir, `tree-${(counter += 1)}`);
  mkdirSync(dirname(join(root, config)), { recursive: true });
  copyFileSync(config, join(root, config));
  mkdirSync(dirname(join(root, file)), { recursive: true });
  writeFileSync(join(root, file), text);
  const result = spawnSync(oxlint, ["--deny-warnings", "--format", "default", "-c", config, file], {
    cwd: root,
    encoding: "utf8",
  });
  return { status: result.status, output: result.stdout + result.stderr };
}

const reexport = (specifier: string) => `export { x } from "${specifier}";\n`;
const REACT_MESSAGE = "must not reach server code";

describe("blocking lint rules of the entries", { timeout: 30_000 }, () => {
  it.each([
    ["src/react/a.ts", "../index.js"],
    ["src/react/a.ts", ".."],
    ["src/react/a.ts", "../"],
    ["src/react/a.tsx", "../index.js"],
    ["src/react/a.tsx", "../web/index.js"],
    ["src/react/hooks/a.ts", "../../index.js"],
    ["src/react/hooks/a.ts", "../.."],
    ["src/react/hooks/a.tsx", "../.."],
    ["src/react/hooks/a/b.ts", "../../../index.js"],
    ["src/react/hooks/a/b.tsx", "../../.."],
  ])("blocks %s importing %s", (file, specifier) => {
    const { status, output } = lint(".oxlintrc.json", file, reexport(specifier));
    expect(output).toContain(REACT_MESSAGE);
    expect(status).toBe(1);
  });

  it.each([
    ["src/react/a.ts", "../web/contract.js"],
    ["src/react/a.tsx", "./b.js"],
    ["src/react/hooks/a.tsx", "../../web/contract.js"],
    ["src/react/hooks/a.ts", ".."],
    ["src/react/hooks/a/b.tsx", "../../../web/contract.js"],
  ])("accepts %s importing %s", (file, specifier) => {
    const { status, output } = lint(".oxlintrc.json", file, reexport(specifier));
    expect(output).not.toContain(REACT_MESSAGE);
    expect(status).toBe(0);
  });

  it.each([
    ["src/web/a.ts", "../react/index.js"],
    ["src/web/a.tsx", "../react/index.js"],
  ])("blocks %s importing %s", (file, specifier) => {
    const { status, output } = lint(".oxlintrc.json", file, reexport(specifier));
    expect(output).toContain("identkit/web must not import identkit/react");
    expect(status).toBe(1);
  });

  it.each(["identkit", "identkit/web", "identkit/web/contract", "identkit/postgres"])(
    "blocks a registry item importing %s",
    (specifier) => {
      const { status, output } = lint(
        "registry/.oxlintrc.json",
        "registry/src/a.ts",
        reexport(specifier),
      );
      expect(output).toMatch(/identkit\/react only|must not reach the server library/);
      expect(status).toBe(1);
    },
  );

  it("blocks a registry item importing the test helpers by the package name", () => {
    const { status, output } = lint(
      "registry/.oxlintrc.json",
      "registry/src/a.ts",
      reexport("@identkit/registry"),
    );
    expect(output).toContain("test helpers of this package must not reach a shipped item");
    expect(status).toBe(1);
  });

  it("accepts a registry item importing identkit/react", () => {
    const { status } = lint(
      "registry/.oxlintrc.json",
      "registry/src/a.ts",
      reexport("identkit/react"),
    );
    expect(status).toBe(0);
  });
});
