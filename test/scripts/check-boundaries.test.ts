import { spawnSync } from "node:child_process";
import { copyFileSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { afterAll, describe, expect, it } from "vitest";

const dir = mkdtempSync(join(tmpdir(), "identkit-boundaries-"));
afterAll(() => {
  rmSync(dir, { recursive: true, force: true });
});

let counter = 0;

/** A tree with the real config and the given files; returns its root. */
function tree(files: Record<string, string>) {
  const root = join(dir, `tree-${(counter += 1)}`);
  mkdirSync(root);
  copyFileSync(".oxlintrc.boundaries.json", join(root, ".oxlintrc.boundaries.json"));
  for (const [name, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, name)), { recursive: true });
    writeFileSync(join(root, name), text);
  }
  return root;
}

function run(root: string, flags: string[] = [], env: Record<string, string> = {}) {
  const result = spawnSync(
    process.execPath,
    ["scripts/check-boundaries.mjs", "--root", root, ...flags],
    { encoding: "utf8", env: { PATH: process.env.PATH ?? "", CI: "true", ...env } },
  );
  return { status: result.status, lines: result.stdout.trimEnd().split("\n") };
}

const warning = (file: string, line: number, message: string) =>
  `::warning file=${file},line=${line}::${message}`;

describe("check-boundaries", { timeout: 30_000 }, () => {
  it("reports a clean tree with zero violations", () => {
    const root = tree({ "src/a.ts": "export const a = 1;\n" });
    expect(run(root, ["--strict"])).toEqual({
      status: 0,
      lines: ["module boundary violations: 0"],
    });
  });

  it("warns about a value cycle in src and exits 0 in warn mode", () => {
    const root = tree({
      "src/a.ts": 'import { b } from "./b.js";\nexport const a = () => b;\n',
      "src/b.ts": 'import { a } from "./a.js";\nexport const b = () => a;\n',
    });
    const { status, lines } = run(root);
    expect(status).toBe(0);
    expect(lines.at(-1)).toBe("module boundary violations: 2");
    expect(lines[0]).toMatch(/^::warning file=src\/a\.ts,line=1::import cycle/);
  });

  it("exits 1 with --strict when a violation exists", () => {
    const root = tree({ "src/a.ts": 'import { x } from "../test/helpers.js";\nexport { x };\n' });
    const { status, lines } = run(root, ["--strict"]);
    expect(status).toBe(1);
    expect(lines[0]).toBe(
      warning(
        "src/a.ts",
        1,
        "src must not import test, scripts, packages, apps, registry or migrations code",
      ),
    );
  });

  it.each([
    ["src/a.ts", "./testing/index.js", "production modules must not import src/testing"],
    ["src/a.ts", "./postgres/index.js", "core modules must not import a store adapter"],
    ["src/oauth/a.ts", "../storage/memory.js", "core modules must reach the memory store"],
    ["src/d1/a.ts", "../postgres/index.js", "a store adapter must not import another"],
    ["packages/web/src/a.ts", "identkit/testing", "packages/web runtime code imports identkit"],
    ["packages/web/test/a.ts", "identkit/src/x.js", "import a package only through its public"],
    ["packages/react/src/a.ts", "identkit", "packages/react runtime code must not import"],
    ["registry/src/a.ts", "@identkit/react/dist/x.js", "import a package only through its public"],
    ["apps/example/a.ts", "@identkit/web/src/x.js", "import a package only through its public"],
  ])("flags %s importing %s", (file, specifier, message) => {
    const root = tree({ [file]: `import { x } from "${specifier}";\nexport { x };\n` });
    const { status, lines } = run(root, ["--strict"]);
    expect(status).toBe(1);
    expect(lines[0]).toContain(message);
  });

  it("accepts the public entries of identkit and its packages", () => {
    const root = tree({
      "packages/web/src/a.ts": 'import { x } from "identkit";\nexport { x };\n',
      "packages/web/test/a.ts": 'import { x } from "identkit/testing";\nexport { x };\n',
      "packages/react/src/a.ts": 'import { x } from "@identkit/web/contract";\nexport { x };\n',
      "apps/example/a.ts": 'import { x } from "identkit/postgres";\nexport { x };\n',
      "src/index.ts": 'export { x } from "./storage/memory.js";\n',
      "src/storage/memory.ts": "export const x = 1;\n",
    });
    expect(run(root, ["--strict"]).status).toBe(0);
  });

  it("prints no text of the checked code in annotation mode", () => {
    const hostile = "../test/%0A::error::injected,file=x";
    const root = tree({ "src/a.ts": `import { x } from "${hostile}";\nexport { x };\n` });
    const { lines } = run(root);
    expect(lines.join("\n")).not.toContain("injected");
    expect(lines[0]).toMatch(/^::warning file=src\/a\.ts,line=1::src must not import/);
  });

  it("escapes a file path in the annotation property", () => {
    const root = tree({ "src/a,b:c.ts": 'import { x } from "../test/y.js";\nexport { x };\n' });
    expect(run(root).lines[0]).toMatch(/^::warning file=src\/a%2Cb%3Ac\.ts,line=1::/);
  });

  it("skips with a fixed note when oxlint cannot read the config", () => {
    const root = tree({ "src/a.ts": "export const a = 1;\n" });
    writeFileSync(join(root, ".oxlintrc.boundaries.json"), "{ not json");
    const warn = run(root);
    expect(warn.status).toBe(0);
    expect(warn.lines).toEqual(["::warning::module boundaries skipped: oxlint did not finish"]);
    expect(run(root, ["--strict"]).status).toBe(1);
  });
});
