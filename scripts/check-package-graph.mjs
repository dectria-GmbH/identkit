// Checks the packed `identkit` tarball the way a consumer receives it. Run it after `pnpm build`.
// It packs the package, installs the tarball into an empty project without React, and fails with
// exit 1 and one message per problem when:
//   - the `exports` map lacks one of EXPECTED_KEYS,
//   - an entry of `exports` other than identkit/react cannot be imported without React,
//   - identkit/react can be imported without React, or fails for another reason than the missing
//     package `react` (the project is not React-free, so the other imports prove nothing),
//   - the import graph breaks a rule:
//       core entries (., /postgres, /d1, /testing): reach no dist/web, no dist/react, no `react`;
//       web entries (/web, /web/contract): reach no dist/react, no `react` (they may reach the
//       core: the handler is built on it);
//       /web/contract: no runtime import at all;
//       /react: reaches only dist/react, dist/web/contract.js and the bare `react` at run time.
//     The rules hold for the .js graph and the .d.ts graph, except the react types, which may
//     reach the core types; the react declaration files themselves import `react` only.
//   - a file uses a specifier that the walk cannot follow: `import()` with a computed
//     specifier, `require`, `createRequire`, `/// <reference>` or `import x = require()`
//     is reported instead of skipped. Not covered: a specifier that is built at run time through
//     other means (`new Function`, `eval`); no static walk can see it, and the import test of
//     every entry without React is the net for it.
//
// The source rules (lint, check-boundaries) see only what is imported from `src`. This check sees
// the files that ship, so a dependency that moved into the wrong entry fails here even if every
// source rule stays green.
//
// Usage: node scripts/check-package-graph.mjs [package root]
import { execFileSync, spawnSync } from "node:child_process";
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { parseAst } from "rolldown/parseAst";

const root = resolve(process.argv[2] ?? resolve(dirname(fileURLToPath(import.meta.url)), ".."));
const NAME = "identkit";
const REACT_KEY = "./react";
const EXPECTED_KEYS = [
  ".",
  "./postgres",
  "./d1",
  "./testing",
  "./web",
  "./web/contract",
  "./react",
];
const WEB_KEYS = new Set(["./web", "./web/contract"]);
const CONTRACT_KEY = "./web/contract";
const isReactPackage = (specifier) => /^react(-dom)?(\/|$)/.test(specifier);

/** The file targets of an `exports` entry: the `default` and `types` condition. */
function targets(value) {
  if (typeof value === "string") return [value];
  return Object.values(value).flatMap(targets);
}

/** A string the parser knows: a string literal or a template literal without expressions. */
function staticString(node) {
  if (node?.type === "Literal" && typeof node.value === "string") return node.value;
  if (node?.type === "TemplateLiteral" && node.expressions.length === 0) {
    return node.quasis[0]?.value.cooked ?? undefined;
  }
  return undefined;
}

/** The module specifiers of one built file, and the uses that the walk cannot follow. */
function specifiers(file) {
  const code = readFileSync(file, "utf8");
  if (file.endsWith(".d.ts")) {
    const patterns = [
      /(?:\bfrom|\bimport\s*\(|\bimport)\s*["']([^"']+)["']/g,
      /\brequire\s*\(\s*["']([^"']+)["']\s*\)/g,
      /\/\/\/\s*<reference\s+(?:types|path)\s*=\s*["']([^"']+)["']/g,
    ];
    return {
      found: patterns.flatMap((pattern) => [...code.matchAll(pattern)].map((match) => match[1])),
      opaque: [],
    };
  }
  const found = [];
  const opaque = [];
  const visit = (node) => {
    if (!node || typeof node.type !== "string") return;
    if (
      [
        "ImportDeclaration",
        "ExportNamedDeclaration",
        "ExportAllDeclaration",
        "ImportExpression",
      ].includes(node.type) &&
      node.source
    ) {
      const specifier = staticString(node.source);
      if (specifier !== undefined) found.push(specifier);
      else opaque.push("import() with a computed specifier");
    }
    if (
      node.type === "CallExpression" &&
      node.callee.type === "Identifier" &&
      ["require", "createRequire"].includes(node.callee.name)
    ) {
      opaque.push(`${node.callee.name}()`);
    }
    for (const child of Object.values(node)) {
      if (Array.isArray(child)) child.forEach(visit);
      else if (child && typeof child === "object") visit(child);
    }
  };
  visit(parseAst(code));
  return { found, opaque };
}

/** The file that a relative specifier names, in the .js or the .d.ts graph. */
function resolveRelative(from, specifier) {
  const declaration = from.endsWith(".d.ts");
  const path = resolve(dirname(from), specifier);
  const candidates = path.endsWith(".js")
    ? [declaration ? path.replace(/\.js$/, ".d.ts") : path]
    : [join(path, declaration ? "index.d.ts" : "index.js")];
  return candidates.find((candidate) => existsSync(candidate));
}

/** Every file and bare specifier that an entry file reaches. */
function reach(entry) {
  const files = new Map([[entry, []]]);
  const bare = new Map();
  const queue = [entry];
  const unresolved = [];
  const opaque = [];
  while (queue.length > 0) {
    const file = queue.pop();
    const { found, opaque: hidden } = specifiers(file);
    opaque.push(...hidden.map((use) => `${file} uses ${use}`));
    for (const specifier of found) {
      if (!specifier.startsWith(".")) {
        bare.set(specifier, [...(bare.get(specifier) ?? []), file]);
        continue;
      }
      const target = resolveRelative(file, specifier);
      if (target === undefined) unresolved.push(`${file} imports ${specifier}`);
      else if (!files.has(target)) {
        files.set(target, [file]);
        queue.push(target);
      }
    }
  }
  return { files: [...files.keys()], bare, unresolved, opaque };
}

function graphFindings(installed, key, targetPath) {
  const dist = join(installed, "dist");
  const under = (file, directory) => file.startsWith(join(dist, directory) + "/");
  const { files, bare: bareImports, unresolved, opaque } = reach(join(installed, targetPath));
  const bare = [...bareImports.keys()];
  const label = `${NAME}${key.slice(1)} ${targetPath.endsWith(".d.ts") ? "types" : "js"}`;
  const found = [
    ...unresolved.map((text) => `${label}: unresolved import: ${relative(installed, text)}`),
    ...opaque.map((text) => `${label}: ${relative(installed, text)}, which no static walk follows`),
  ];
  const problem = (text) => found.push(`${label}: ${text}`);
  const show = (file) => relative(installed, file);

  const reactBare = bare.filter(isReactPackage);
  if (key === REACT_KEY) {
    if (targetPath.endsWith(".d.ts")) {
      for (const [specifier, importers] of bareImports) {
        const own = importers.filter((file) => under(file, "react"));
        if (own.length > 0 && !isReactPackage(specifier)) {
          problem(`${show(own[0])} imports the package ${specifier}`);
        }
      }
      return found;
    }
    const outside = files.filter(
      (file) => !under(file, "react") && file !== join(dist, "web", "contract.js"),
    );
    if (outside.length > 0) {
      const more = outside.length > 1 ? ` (and ${outside.length - 1} more files)` : "";
      problem(
        `reaches ${show(outside[0])}; only dist/react and dist/web/contract.js are allowed${more}`,
      );
    }
    for (const specifier of bare) {
      if (!isReactPackage(specifier)) problem(`imports the package ${specifier}`);
    }
    return found;
  }

  if (reactBare.length > 0)
    problem(`imports ${reactBare.join(", ")}, which a consumer may not have`);
  for (const file of files) {
    if (under(file, "react")) problem(`reaches ${show(file)}`);
    if (!WEB_KEYS.has(key) && under(file, "web")) problem(`reaches ${show(file)}`);
  }
  if (
    key === CONTRACT_KEY &&
    !targetPath.endsWith(".d.ts") &&
    (files.length > 1 || bare.length > 0)
  ) {
    problem("has a runtime import; a browser bundle must load it alone");
  }
  return found;
}

function importFailure(project, key) {
  const specifier = `${NAME}${key.slice(1)}`;
  const result = spawnSync(
    process.execPath,
    ["--input-type=module", "-e", `await import(${JSON.stringify(specifier)});`],
    { cwd: project, encoding: "utf8" },
  );
  return result.status === 0 ? undefined : result.stderr;
}

/**
 * The optional peers other than React and its types, at the version that the repository tests
 * against. An entry such as identkit/postgres needs its peer to load.
 */
function optionalPeers() {
  const manifest = JSON.parse(readFileSync(join(root, "package.json"), "utf8"));
  const dev = manifest.devDependencies ?? {};
  const names = Object.entries(manifest.peerDependenciesMeta ?? {})
    .filter(([name, meta]) => meta.optional && !isReactPackage(name) && name !== "@types/react")
    .map(([name]) => name);
  return Object.fromEntries(
    names.map((name) => [name, dev[name] ?? manifest.peerDependencies[name]]),
  );
}

const scratch = mkdtempSync(join(tmpdir(), "identkit-package-graph-"));
const findings = [];
try {
  const packDirectory = join(scratch, "pack");
  mkdirSync(packDirectory);
  execFileSync("npm", ["pack", "--ignore-scripts", "--pack-destination", packDirectory], {
    cwd: root,
    stdio: ["ignore", "ignore", "inherit"],
  });
  const [tarball] = readdirSync(packDirectory);
  const project = join(scratch, "consumer");
  mkdirSync(project);
  const manifest = {
    name: "consumer",
    private: true,
    type: "module",
    dependencies: { [NAME]: `file:${join(packDirectory, tarball)}`, ...optionalPeers() },
  };
  writeFileSync(join(project, "package.json"), JSON.stringify(manifest));
  execFileSync(
    "pnpm",
    ["install", "--ignore-workspace", "--no-frozen-lockfile", "--prefer-offline"],
    {
      cwd: project,
      stdio: ["ignore", "ignore", "inherit"],
    },
  );

  const installed = join(project, "node_modules", NAME);
  const exportsMap =
    JSON.parse(readFileSync(join(installed, "package.json"), "utf8")).exports ?? {};
  for (const key of EXPECTED_KEYS) {
    if (!(key in exportsMap)) findings.push(`the exports map lacks ${key}`);
  }
  for (const [key, value] of Object.entries(exportsMap)) {
    for (const path of targets(value)) findings.push(...graphFindings(installed, key, path));
    if (key === REACT_KEY) continue;
    const failure = importFailure(project, key);
    if (failure !== undefined)
      findings.push(`${NAME}${key.slice(1)} cannot be imported without React:\n${failure}`);
  }

  const control = importFailure(project, REACT_KEY);
  if (control === undefined) {
    findings.push(
      `control: ${NAME}/react loaded in a project without React, so the project is not React-free`,
    );
  } else if (!control.includes("ERR_MODULE_NOT_FOUND") || !control.includes("package 'react'")) {
    findings.push(
      `control: ${NAME}/react failed, but not on the missing package react:\n${control}`,
    );
  }
} finally {
  rmSync(scratch, { recursive: true, force: true });
}

if (findings.length > 0) {
  console.error(`The packed package breaks its entry rules:\n${findings.join("\n")}`);
  process.exit(1);
}
console.log("packed package: every entry imports without React, and the import graph holds");
