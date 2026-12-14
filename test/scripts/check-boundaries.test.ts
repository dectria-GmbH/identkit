import { spawnSync } from "node:child_process";
import { copyFileSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { afterAll, describe, expect, it } from "vitest";

const dir = mkdtempSync(join(tmpdir(), "identkit-boundaries-"));
afterAll(() => {
  rmSync(dir, { recursive: true, force: true });
});

const CONFIGS = [".oxlintrc.boundaries.json", ".oxlintrc.boundaries-paths.json"];

let counter = 0;

/** A tree with the real config and the given files; returns its root. */
function tree(files: Record<string, string>) {
  const root = join(dir, `tree-${(counter += 1)}`);
  mkdirSync(root);
  for (const config of CONFIGS) copyFileSync(config, join(root, config));
  for (const target of ["src", "registry", "apps"]) mkdirSync(join(root, target));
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
      warning("src/a.ts", 1, "src must not import test code, scripts or other packages"),
    );
  });

  it.each([
    ["src/a.ts", "./testing/index.js", "production code must not import src/testing"],
    ["src/a.ts", "./postgres/index.js", "core modules must not import a store adapter"],
    ["src/oauth/a.ts", "../storage/memory.js", "core modules reach the memory store"],
    ["src/d1/a.ts", "../postgres/index.js", "a store adapter must not import another"],
    ["src/web/a.ts", "../testing/index.js", "identkit/web reaches the core only through"],
    ["src/web/a.ts", "../storage/memory.js", "identkit/web reaches the core only through"],
    ["src/web/routes/a.ts", "../../oauth/x.js", "identkit/web reaches the core only through"],
    ["src/web/routes/a/b.ts", "../../../postgres/index.js", "identkit/web reaches the core only"],
    ["src/web/a.ts", "../react/index.js", "identkit/web must not import identkit/react"],
    ["src/web/routes/a.ts", "../../react/index.js", "identkit/web must not import identkit/react"],
    ["src/web/a.ts", "identkit/testing", "src must not import its own package by name"],
    ["src/react/a.ts", "../index.js", "identkit/react reaches the rest of the package only"],
    ["src/react/a.ts", "..", "identkit/react reaches the rest of the package only"],
    ["src/react/a.ts", "../", "identkit/react reaches the rest of the package only"],
    ["src/react/a.tsx", "../index.js", "identkit/react reaches the rest of the package only"],
    ["src/react/a.tsx", "..", "identkit/react reaches the rest of the package only"],
    ["src/react/hooks/a.ts", "../..", "identkit/react reaches the rest of the package"],
    ["src/react/hooks/a.tsx", "../../index.js", "identkit/react reaches the rest of the package"],
    ["src/react/hooks/a.tsx", "../..", "identkit/react reaches the rest of the package"],
    ["src/react/hooks/a/b.ts", "../../..", "identkit/react reaches the rest of the package"],
    ["src/react/hooks/a/b.tsx", "../../../index.js", "identkit/react reaches the rest of the"],
    ["src/web/a.tsx", "../react/index.js", "identkit/web must not import identkit/react"],
    ["src/web/a.tsx", "../testing/index.js", "identkit/web reaches the core only through"],
    ["src/react/a.ts", "../web/index.js", "identkit/react reaches the rest of the package only"],
    ["src/react/a.ts", "../web/handler.js", "identkit/react reaches the rest of the package only"],
    ["src/react/a.ts", "../testing/index.js", "identkit/react reaches the rest of the package"],
    ["src/react/hooks/a.ts", "../../index.js", "identkit/react reaches the rest of the package"],
    [
      "src/react/hooks/a.ts",
      "../../web/index.js",
      "identkit/react reaches the rest of the package",
    ],
    ["src/react/hooks/a/b.ts", "../../../web/index.js", "identkit/react reaches the rest of the"],
    ["src/react/a.ts", "identkit", "src must not import its own package by name"],
    ["src/a.ts", "./web/index.js", "core modules must not import src/web or src/react"],
    ["src/oauth/a.ts", "../react/index.js", "core modules must not import src/web or src/react"],
    ["src/postgres/a.ts", "../web/index.js", "core modules must not import src/web or src/react"],
    ["registry/src/a.ts", "identkit/react/dist/x.js", "import a package only through its public"],
    ["registry/src/a.ts", "identkit/src/x.js", "import a package only through its public"],
    [
      "registry/test/a.ts",
      "identkit/web/contract/x.js",
      "import a package only through its public",
    ],
    ["registry/test/a.ts", "identkit/web/handler.js", "import a package only through its public"],
    ["apps/example/a.ts", "identkit/web/src/x.js", "import a package only through its public"],
    ["apps/example/a.ts", "identkit/react/x.js", "import a package only through its public"],
    ["apps/example/a.ts", "identkit/postgres/x.js", "import a package only through its public"],
    ["apps/example/a.ts", "@identkit/registry", "only registry/test and app tests import it"],
    ["apps/example/lib/a.ts", "@identkit/registry", "only registry/test and app tests import it"],
    ["registry/src/a.ts", "@identkit/registry", "only registry/test and app tests import it"],
    ["apps/example/a.ts", "@identkit/web", "do not exist"],
    ["apps/example/a.ts", "@identkit/react/x.js", "do not exist"],
    ["registry/src/a.ts", "identkit", "registry items import identkit/react only"],
    ["registry/src/a.ts", "identkit/web", "registry items import identkit/react only"],
    ["registry/src/a.ts", "identkit/web/contract", "registry items import identkit/react only"],
    ["registry/src/a.ts", "identkit/postgres", "registry items import identkit/react only"],
    ["src/a.ts", "identkit/testing", "src must not import its own package by name"],
    ["src/postgres/a.ts", "identkit/d1", "src must not import its own package by name"],
    ["src/testing/a.ts", "identkit", "src must not import its own package by name"],
    ["registry/src/a.ts", "../..", "a relative import must not leave its package"],
    ["src/react/a.ts", "./../../web/src/x.js", "must be canonical"],
    ["src/react/a.ts", ".././../web/src/x.js", "must be canonical"],
    ["src/react/a.ts", "../src/../../web/x.js", "must be canonical"],
    ["src/react/a.ts", "../.../../../web/src/x.js", "must be canonical"],
    ["src/react/a.ts", "..//../web/src/x.js", "must be canonical"],
    ["src/react/a.ts", "..\\..\\web\\src\\x.js", "must be canonical"],
    ["src/react/a.ts", "../%2e%2e/web/src/x.js", "must be canonical"],
    ["registry/src/a.ts", "../.../../web/src/x.js", "must be canonical"],
    ["registry/test/a.ts", "..//..//web/src/x.js", "must be canonical"],
    ["apps/example/lib/a.ts", "..//../../web/src/x.js", "must be canonical"],
    ["src/a.ts", "../.../../testing/index.js", "must be canonical"],
    ["src/a.ts", ".//testing/index.js", "must be canonical"],
    ["src/oauth/a.ts", "../storage//memory.js", "must be canonical"],
    ["src/a.ts", ".\\testing\\index.js", "must be canonical"],
    ["src/a.ts", "./%2e%2e/test/helpers.js", "must be canonical"],
    ["registry/src/a.ts", "@/../../src/testing/index.js", "an @/ import must stay"],
    ["registry/src/a.ts", "@/../../src/web/index.js", "an @/ import must stay"],
    ["registry/src/a.ts", "@/lib//x.js", "an @/ import must stay"],
    ["registry/test/a.ts", "@/./x.js", "an @/ import must stay"],
    ["apps/example/lib/a.ts", "@/../../src/testing/index.js", "an @/ import must stay"],
    ["apps/example/lib/a.ts", "@/node_modules/identkit/src/x.js", "an @/ import must stay"],
    ["src/web/b.ts", "../node_modules/identkit/src/testing/index.js", "must be canonical"],
    ["src/oauth/a.ts", "../storage/memory.ts", "only through the store"],
    ["src/oauth/a.ts", "../storage/memory.mjs", "only through the store"],
    ["src/oauth/a.ts", "../storage/memory.tsx", "only through the store"],
    ["src/storage/a.ts", "./memory.ts", "only through the store"],
    ["src/a.ts", "identkit\\src\\testing\\index.js", "must be canonical"],
    ["src/web/a.ts", "x\\..\\..\\src\\testing\\index.js", "must be canonical"],
    ["registry/src/a.ts", "@\\..\\..\\src\\testing\\index.js", "must be canonical"],
    ["registry/src/a.ts", "@//lib/x.js", "an @/ import must stay"],
    ["apps/example/lib/a.ts", "@//lib/x.js", "an @/ import must stay"],
    ["src/a.ts", "./../test/helpers.js", "src must not import test code"],
    ["src/a.ts", "../../outside.js", "a relative import must not leave src"],
    ["src/a.ts", "..", "a relative import must not leave src"],
    ["src/oauth/a.ts", "../../x.js", "a relative import must not leave src"],
    [
      "registry/test/a.ts",
      "../../web/src/index.js",
      "a relative import must not leave its package",
    ],
    ["registry/test/a/b/a.ts", "../../../../x/y.js", "a relative import must not leave"],
    [
      "apps/example/test/a.ts",
      "../../../scripts/x.mjs",
      "a relative import must not leave its package",
    ],
  ])("flags %s importing %s", (file, specifier, message) => {
    const root = tree({
      [file]: `import { x } from ${JSON.stringify(specifier)};\nexport { x };\n`,
    });
    const { status, lines } = run(root, ["--strict"]);
    expect(status).toBe(1);
    expect(lines.join("\n")).toContain(message);
  });

  it("accepts relative paths in canonical form, also with a leading dot in a name", () => {
    const root = tree({
      "src/a.ts": 'import { x } from "./.well-known/x.js";\nexport { x };\n',
      "registry/src/c.ts": 'import { x } from "@/lib/x.js";\nexport { x };\n',
      "src/oauth/b.ts": 'import { x } from "../a.b/x.js";\nexport { x };\n',
    });
    expect(run(root, ["--strict"])).toEqual({
      status: 0,
      lines: ["module boundary violations: 0"],
    });
  });

  it("accepts the public entries of identkit", () => {
    const root = tree({
      "src/web/a.ts": 'import { x } from "../index.js";\nexport { x };\n',
      "src/web/b.ts": 'import { x } from "./a.js";\nexport { x };\n',
      "src/web/routes/a.ts":
        'import { x } from "../../index.js";\nimport { y } from "../b.js";\nexport { x, y };\n',
      "src/react/a.ts": 'import { x } from "../web/contract.js";\nexport { x };\n',
      "src/react/hooks/a.ts":
        'import { x } from "../../web/contract.js";\n' +
        'import { y } from "../a.js";\nexport { x, y };\n',
      "registry/src/a.ts": 'import { x } from "identkit/react";\nexport { x };\n',
      "registry/test/a.ts": 'import { x } from "identkit/web/contract";\nexport { x };\n',
      "apps/example/a.ts": 'import { x } from "identkit/postgres";\nexport { x };\n',
      "src/index.ts": 'export { x } from "./storage/memory.js";\n',
      "src/storage/memory.ts": "export const x = 1;\n",
      "apps/example/test/a.ts": 'import { x } from "../scripts/x.mjs";\nexport { x };\n',
      "apps/example/test/b.ts": 'import { x } from "@identkit/registry";\nexport { x };\n',
      "registry/test/b.ts": 'import { x } from "@identkit/registry";\nexport { x };\n',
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

  it("escapes percent, carriage return and newline in a file path", () => {
    const root = tree({ "src/p%0A\n\rq.ts": 'import { x } from "../test/y.js";\nexport { x };\n' });
    const { lines } = run(root);
    expect(lines).toHaveLength(2);
    expect(lines[0]).toMatch(/^::warning file=src\/p%250A%0A%0Dq\.ts,line=1::/);
  });

  it("skips when oxlint checked no file, and fails closed with --strict", () => {
    const root = tree({ "src/node_modules/a.ts": "export const a = 1;\n" });
    const warn = run(root);
    expect(warn.status).toBe(0);
    expect(warn.lines).toEqual(["::warning::module boundaries skipped: oxlint checked no file"]);
    expect(run(root, ["--strict"]).status).toBe(1);
  });

  it("annotates the first 10 findings and lists the rest as plain lines", () => {
    const files: Record<string, string> = {};
    for (let n = 10; n < 24; n += 1) {
      files[`src/f${n}.ts`] = 'import { x } from "../test/y.js";\nexport { x };\n';
    }
    const { status, lines } = run(tree(files));
    expect(status).toBe(0);
    expect(lines.filter((line) => line.startsWith("::warning file="))).toHaveLength(10);
    expect(lines[10]).toBe(
      "src/f20.ts:1: src must not import test code, scripts or other packages",
    );
    expect(lines.at(-1)).toBe(
      "module boundary violations: 14; GitHub shows 10, the other 4 are plain lines above",
    );
  });

  it("escapes a hostile file name in a plain line after the first 10 findings", () => {
    const files: Record<string, string> = {};
    for (let n = 10; n < 20; n += 1) {
      files[`src/f${n}.ts`] = 'import { x } from "../test/y.js";\nexport { x };\n';
    }
    files["src/z\n::error::boom.ts"] = 'import { x } from "../test/y.js";\nexport { x };\n';
    const { lines } = run(tree(files));
    expect(lines[10]).toBe(
      "src/z%0A%3A%3Aerror%3A%3Aboom.ts:1: " +
        "src must not import test code, scripts or other packages",
    );
    expect(lines.filter((line) => line.startsWith("::error"))).toEqual([]);
  });

  it("skips when a folder to check does not exist, and fails closed with --strict", () => {
    const root = tree({ "src/a.ts": "export const a = 1;\n" });
    rmSync(join(root, "apps"), { recursive: true });
    const warn = run(root);
    expect(warn.status).toBe(0);
    expect(warn.lines).toEqual([
      "::warning::module boundaries skipped: a folder to check does not exist",
    ]);
    expect(run(root, ["--strict"]).status).toBe(1);
  });

  it("skips with a fixed note when a config is not plain JSON", () => {
    const root = tree({ "src/a.ts": "export const a = 1;\n" });
    writeFileSync(join(root, ".oxlintrc.boundaries.json"), '{ // a comment\n"overrides": [] }');
    const warn = run(root);
    expect(warn.status).toBe(0);
    expect(warn.lines).toEqual([
      "::warning::module boundaries skipped: a config is missing or is not plain JSON",
    ]);
    expect(run(root, ["--strict"]).status).toBe(1);
  });

  it("names a syntax error as the reason and fails closed with --strict", () => {
    const root = tree({ "src/a.ts": "export const = ;\n" });
    const warn = run(root);
    expect(warn.status).toBe(0);
    expect(warn.lines).toEqual([
      "::warning::module boundaries skipped: oxlint reported an error, " +
        "for example a syntax error in a checked file",
    ]);
    expect(run(root, ["--strict"]).status).toBe(1);
  });
});
