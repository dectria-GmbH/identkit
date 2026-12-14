import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { afterAll, describe, expect, it } from "vitest";

const dir = mkdtempSync(join(tmpdir(), "identkit-package-graph-test-"));
afterAll(() => {
  rmSync(dir, { recursive: true, force: true });
});

const EXPECTED = [".", "./postgres", "./d1", "./testing", "./web", "./web/contract", "./react"];

const manifest = {
  name: "identkit",
  version: "1.0.0",
  type: "module",
  exports: {
    ".": { types: "./dist/index.d.ts", default: "./dist/index.js" },
    "./postgres": { types: "./dist/postgres.d.ts", default: "./dist/postgres.js" },
    "./d1": { types: "./dist/d1.d.ts", default: "./dist/d1.js" },
    "./testing": { types: "./dist/testing.d.ts", default: "./dist/testing.js" },
    "./web": { types: "./dist/web/index.d.ts", default: "./dist/web/index.js" },
    "./web/contract": { types: "./dist/web/contract.d.ts", default: "./dist/web/contract.js" },
    "./react": { types: "./dist/react/index.d.ts", default: "./dist/react/index.js" },
  },
  files: ["dist"],
};

/** The built files of a package that follows every rule. */
const valid = (): Record<string, string> => ({
  "dist/index.js": "export const core = 1;\n",
  "dist/index.d.ts": "export declare const core = 1;\n",
  "dist/postgres.js": 'export { core } from "./index.js";\n',
  "dist/postgres.d.ts": 'export { core } from "./index.js";\n',
  "dist/d1.js": 'export { core } from "./index.js";\n',
  "dist/d1.d.ts": 'export { core } from "./index.js";\n',
  "dist/testing.js": 'export { core } from "./index.js";\n',
  "dist/testing.d.ts": 'export { core } from "./index.js";\n',
  "dist/web/index.js": 'import { core } from "../index.js";\nexport const web = core;\n',
  "dist/web/index.d.ts":
    'export declare const web: number;\nexport type { core } from "../index.js";\n',
  "dist/web/contract.js": "export const routes = {};\n",
  "dist/web/contract.d.ts": "export declare const routes: {};\n",
  "dist/react/index.js":
    'import "react";\nimport { routes } from "../web/contract.js";\nexport { routes };\n',
  "dist/react/index.d.ts": 'export { routes } from "../web/contract.js";\n',
});

let counter = 0;

/** Writes the files into a package root and runs the check on it. */
function check(
  files: Record<string, string>,
  exportsMap?: Record<string, unknown>,
  fields: Record<string, unknown> = {},
) {
  const root = join(dir, `package-${(counter += 1)}`);
  mkdirSync(root);
  writeFileSync(
    join(root, "package.json"),
    JSON.stringify({ ...manifest, exports: exportsMap ?? manifest.exports, ...fields }),
  );
  for (const [name, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, name)), { recursive: true });
    writeFileSync(join(root, name), text);
  }
  const result = spawnSync(process.execPath, ["scripts/check-package-graph.mjs", root], {
    encoding: "utf8",
  });
  return { status: result.status, stderr: result.stderr };
}

describe("check-package-graph", { timeout: 60_000 }, () => {
  it("accepts a package that follows every rule", () => {
    const result = check(valid());
    expect(result.stderr).not.toContain("breaks its entry rules");
    expect(result.status).toBe(0);
  });

  it("accepts a require and an import that only a comment of the types names", () => {
    const result = check({
      ...valid(),
      "dist/web/index.d.ts":
        '/** Never `require("react")` here, and never import from "react". */\n' +
        '// import("react") would break the entry\n' +
        "export declare const web: number;\n" +
        'export type { core } from "../index.js";\n',
    });
    expect(result.stderr).not.toContain("breaks its entry rules");
    expect(result.status).toBe(0);
  });

  it("fails when the packed package is not identkit", () => {
    const result = check(valid(), undefined, { name: "identkit-fork" });
    expect(result.stderr).toContain(
      "the tarball holds identkit-fork@1.0.0, not identkit@1.0.0 of package.json",
    );
    expect(result.status).toBe(1);
  });

  it.each([
    [
      "the core reaches the web entry",
      { "dist/index.js": 'export { web } from "./web/index.js";\n' },
      "identkit js: reaches dist/web/index.js",
    ],
    [
      "the core types reach the web entry",
      { "dist/index.d.ts": 'export type { web } from "./web/index.js";\n' },
      "identkit types: reaches dist/web/index.d.ts",
    ],
    [
      "the core reaches the react entry",
      { "dist/index.js": 'export { routes } from "./react/index.js";\n' },
      "identkit js: reaches dist/react/index.js",
    ],
    [
      "the web entry reaches the react entry",
      { "dist/web/index.js": 'export { routes } from "../react/index.js";\n' },
      "identkit/web js: reaches dist/react/index.js",
    ],
    [
      "the web entry imports react",
      { "dist/web/index.js": 'import "react";\nexport const web = 1;\n' },
      "identkit/web js: imports react",
    ],
    [
      "the web types import react",
      {
        "dist/web/index.d.ts":
          'import type { ReactNode } from "react";\nexport type W = ReactNode;\n',
      },
      "identkit/web types: imports react",
    ],
    [
      "the react entry reaches the core",
      { "dist/react/index.js": 'import "react";\nexport { core } from "../index.js";\n' },
      "identkit/react js: reaches dist/index.js; only dist/react and dist/web/contract.js",
    ],
    [
      "the react entry reaches the web handler",
      { "dist/react/index.js": 'import "react";\nexport { web } from "../web/index.js";\n' },
      "identkit/react js: reaches dist/web/index.js",
    ],
    [
      "the react entry imports a server package",
      { "dist/react/index.js": 'import "react";\nimport "@simplewebauthn/server";\n' },
      "identkit/react js: imports the package @simplewebauthn/server",
    ],
    [
      "the contract has a runtime import",
      { "dist/web/contract.js": 'export { core } from "../index.js";\n' },
      "identkit/web/contract js: has a runtime import",
    ],
  ])("fails when %s", (_name, change, message) => {
    const result = check({ ...valid(), ...change });
    expect(result.stderr).toContain(message);
    expect(result.status).toBe(1);
  });

  it.each([
    [
      "the core uses a computed import",
      { "dist/index.js": "export const load = (name) => import(name);\n" },
      "identkit js: dist/index.js uses import() with a computed specifier",
    ],
    [
      "the web entry uses createRequire",
      {
        "dist/web/index.js":
          'import { createRequire } from "node:module";\n' +
          'createRequire(import.meta.url)("react");\n',
      },
      "identkit/web js: dist/web/index.js uses createRequire()",
    ],
    [
      "the web entry uses module.createRequire",
      {
        "dist/web/index.js":
          'import module from "node:module";\n' +
          'module.createRequire(import.meta.url)("react");\n',
      },
      "identkit/web js: dist/web/index.js uses createRequire()",
    ],
    [
      "the core aliases require",
      {
        "dist/index.js":
          'const load = typeof require === "function" ? require : null;\n' +
          'export const core = load?.("react");\n',
      },
      "identkit js: dist/index.js uses require()",
    ],
    [
      "the web types reference react types",
      { "dist/web/index.d.ts": '/// <reference types="react" />\nexport declare const web: 1;\n' },
      "identkit/web types: imports react",
    ],
    [
      "the web types use import = require",
      { "dist/web/index.d.ts": 'import R = require("react");\nexport declare const web: R;\n' },
      "identkit/web types: imports react",
    ],
    [
      "the react types import a server package",
      {
        "dist/react/index.d.ts":
          'import type { Kysely } from "kysely";\nexport type K = Kysely<{}>;\n',
      },
      "identkit/react types: dist/react/index.d.ts imports the package kysely",
    ],
  ])("fails when %s", (_name, change, message) => {
    const result = check({ ...valid(), ...change });
    expect(result.stderr).toContain(message);
    expect(result.status).toBe(1);
  });

  it.each(EXPECTED)("fails when the exports map lacks %s", (key) => {
    const { [key]: _removed, ...rest } = manifest.exports as Record<string, unknown>;
    const result = check(valid(), rest);
    expect(result.stderr).toContain(`the exports map lacks ${key}`);
    expect(result.status).toBe(1);
  });

  it("fails when the exports map is empty", () => {
    const result = check(valid(), {});
    expect(result.stderr).toContain("the exports map lacks ./react");
    expect(result.status).toBe(1);
  });

  it("fails when the react control fails on a broken file, not on the missing package", () => {
    const result = check({ ...valid(), "dist/react/index.js": 'throw new Error("boom");\n' });
    expect(result.stderr).toContain("control: identkit/react failed, but not on the missing");
    expect(result.status).toBe(1);
  });

  it("fails when an entry cannot be imported without react", () => {
    const result = check({
      ...valid(),
      "dist/web/index.js": 'import "react";\nexport const web = 1;\n',
    });
    expect(result.stderr).toContain("identkit/web cannot be imported without React");
    expect(result.status).toBe(1);
  });

  it("fails when the react entry loads without react, so the project is not react-free", () => {
    const result = check({ ...valid(), "dist/react/index.js": "export const routes = {};\n" });
    expect(result.stderr).toContain("control: identkit/react loaded in a project without React");
    expect(result.status).toBe(1);
  });
});
