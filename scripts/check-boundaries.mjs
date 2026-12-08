// Checks the module boundaries of the repository with oxlint and two configs:
// - .oxlintrc.boundaries.json: value import cycles in src/, what src/ may import, what the store
//   adapters may import, what src/web (identkit/web) and src/react (identkit/react) may import,
//   and how registry/ and apps/ reach identkit;
// - .oxlintrc.boundaries-paths.json: a relative import must not leave its package. One override
//   per directory depth says how many "../" stay inside the package (9 levels; deeper files are
//   checked as if they were 8 levels deep). src/ is one package here.
//
// What oxlint cannot see, and what covers it:
// - The no-restricted-imports rule reads the specifier text and resolves nothing. Only
//   import/no-cycle resolves imports.
// - A relative path that leaves a package is reported by the depth rule in the paths config.
//   A src/ file that leaves src by a plain path also fails the build (`rootDir: "src"`,
//   TS6059). The route through a linked package in node_modules
//   (../node_modules/identkit/...) does not: tsc reports no TS6059 for it. So the check
//   reports every `node_modules` segment as a non-canonical path.
// - The deep-path rule of registry/ and apps/ is two regexes, not a `group` with a `!` entry
//   (oxlint 1.96.0 reports no finding at all when one list holds two such groups, seen on
//   2026-12-07). Rust regex has no look-ahead, so the regex for identkit/web/<name> lists the
//   prefixes of "contract". src/web and src/react use one group each, which works.
// - The depth rules of src/web and src/react cover three directory levels each. A file deeper
//   than that is checked as if it were three levels deep.
// - The `@/` alias of the registry and of apps/example (tsconfig `paths`, Vite alias) is
//   checked as text: no `.` or `..` segment, no `//`, `\`, `%` or `node_modules`.
// - `import { type X } from "./x.js"` is a runtime import under `verbatimModuleSyntax`, but
//   oxlint counts it as a type import, so a cycle that closes through it is not reported.
// - Not seen at all: a dynamic `import(`...`)` with a template literal, `require(...)`,
//   `vi.mock("...")`, a type query `typeof import("...")` and `/// <reference path="..." />`.
//   They name a module by a specifier that this rule does not read.
//
// Usage: node scripts/check-boundaries.mjs [--strict] [--raw] [--root <dir>]
// Warn mode, the default, reports each violation and exits 0. With --strict a violation, or a
// check that could not run, exits 1, so a later switch to a blocking check is one flag. --root
// checks another tree that holds its own copy of the configs (the self-test fixtures).
// In CI, the first 10 findings are GitHub Actions warning annotations on their lines; the rest
// are plain lines, because GitHub shows no more than 10 warnings per step.
import { spawnSync } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import { dirname, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const CONFIGS = [".oxlintrc.boundaries.json", ".oxlintrc.boundaries-paths.json"];
const TARGETS = ["src", "registry", "apps"];
const CYCLE_RULE = "import(no-cycle)";
const CYCLE_MESSAGE =
  "import cycle: this import closes a cycle of value imports; extract shared code";
const RESTRICTED_RULE = "eslint(no-restricted-imports)";
// GitHub shows at most 10 warning annotations per step (actions/toolkit, docs/problem-matchers.md,
// "Limitations"). The findings after these are printed as plain lines.
const ANNOTATION_LIMIT = 10;
const GENERIC_MESSAGE = "import not allowed here by the module boundaries";

const args = process.argv.slice(2);
const strict = args.includes("--strict");
const rootFlag = args.indexOf("--root");
const toolRoot = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const root = rootFlag >= 0 ? resolve(args[rootFlag + 1] ?? ".") : toolRoot;
// Raw output only on request or when neither GitHub Actions nor another CI is detected.
const rawOutput =
  args.includes("--raw") ||
  (process.env.GITHUB_ACTIONS === undefined && process.env.CI === undefined);

// A CI runner reads every output line for workflow commands. So in safe mode, the default, this
// script prints fixed text only: a message from a config, a message of this file, and a file
// path. The path is escaped in both places: in the `file=` property of an annotation, where the
// escaping keeps it inside its property, and in a plain line, where it keeps a line break from
// starting a workflow command. Raw output prints the oxlint text unchanged, for local debugging.
// The same escaping is in warn-style.mjs.
/** @param {unknown} text */
const escapeProperty = (text) =>
  String(text)
    .replaceAll("%", "%25")
    .replaceAll("\r", "%0D")
    .replaceAll("\n", "%0A")
    .replaceAll(":", "%3A")
    .replaceAll(",", "%2C");

/**
 * Prints a note, as a warning annotation or, in raw output, as plain text.
 * @param {string} text
 */
function note(text) {
  console.log(rawOutput ? text : `::warning::${text}`);
}

/**
 * Ends the run without a verdict: fixed text, exit 1 only with --strict.
 * @param {string} reason
 */
function skip(reason) {
  note(`module boundaries skipped: ${reason}`);
  process.exitCode = strict ? 1 : 0;
}

/** The messages of the configs. Only these, never oxlint text, reach the CI output. */
function configMessages() {
  const messages = new Set();
  for (const name of CONFIGS) {
    let config;
    try {
      config = JSON.parse(readFileSync(resolve(root, name), "utf8"));
    } catch {
      return null;
    }
    for (const override of config.overrides ?? []) {
      for (const setting of Object.values(override.rules ?? {})) {
        for (const pattern of setting?.[1]?.patterns ?? []) messages.add(pattern.message);
      }
    }
  }
  return messages;
}

/**
 * The fixed text for one oxlint diagnostic.
 * @param {{ code?: string, help?: string }} diagnostic
 * @param {ReadonlySet<unknown>} trusted
 */
function messageOf(diagnostic, trusted) {
  if (diagnostic.code === CYCLE_RULE) return CYCLE_MESSAGE;
  if (diagnostic.code === RESTRICTED_RULE && trusted.has(diagnostic.help)) return diagnostic.help;
  return GENERIC_MESSAGE;
}

/**
 * The diagnostics of oxlint for one config, or a fixed reason if the run failed.
 * @param {string} config
 */
function runOxlint(config) {
  const bin = resolve(toolRoot, "node_modules/.bin/oxlint");
  const run = spawnSync(bin, ["-c", config, "--format", "json", ...TARGETS], {
    cwd: root,
    encoding: "utf8",
    maxBuffer: 64 * 1024 * 1024,
    stdio: ["ignore", "pipe", rawOutput ? "inherit" : "ignore"],
  });
  if (run.error) {
    return {
      reason:
        /** @type {NodeJS.ErrnoException} */ (run.error).code === "ENOBUFS"
          ? "oxlint output is too large"
          : "oxlint did not start",
    };
  }
  let diagnostics;
  let files;
  // With no file to check, oxlint prints a line of text before its JSON.
  const start = run.stdout.indexOf("{");
  if (start < 0) return { reason: "oxlint output is not JSON" };
  try {
    ({ diagnostics, number_of_files: files } = JSON.parse(run.stdout.slice(start)));
  } catch {
    return { reason: "oxlint output is not JSON" };
  }
  if (!Array.isArray(diagnostics)) return { reason: "oxlint output has no list" };
  if (diagnostics.some((diagnostic) => diagnostic.severity === "error")) {
    return { reason: "oxlint reported an error, for example a syntax error in a checked file" };
  }
  if (!(files > 0)) return { reason: "oxlint checked no file" };
  if (run.status !== 0) return { reason: "oxlint did not finish" };
  return { diagnostics };
}

function main() {
  // oxlint skips a folder that does not exist, so a renamed folder would drop its coverage.
  if (TARGETS.some((target) => !existsSync(resolve(root, target)))) {
    skip("a folder to check does not exist");
    return;
  }
  const trusted = configMessages();
  if (trusted === null) {
    skip("a config is missing or is not plain JSON");
    return;
  }
  const diagnostics = [];
  for (const config of CONFIGS) {
    const result = runOxlint(config);
    if (result.reason !== undefined) {
      skip(result.reason);
      return;
    }
    diagnostics.push(...result.diagnostics);
  }
  // Two configs can flag the same import; the first, more specific message stays.
  const seen = new Set();
  const findings = diagnostics
    .filter((diagnostic) => {
      const key = `${diagnostic.filename}:${diagnostic.labels?.[0]?.span?.offset}`;
      return !seen.has(key) && seen.add(key);
    })
    .map((diagnostic) => ({
      file: relative(root, resolve(root, String(diagnostic.filename))),
      line: Number(diagnostic.labels?.[0]?.span?.line ?? 1),
      message: messageOf(diagnostic, trusted),
      raw: `${diagnostic.message} (${diagnostic.help})`,
    }))
    .toSorted((a, b) => a.file.localeCompare(b.file) || a.line - b.line);
  for (const [index, { file, line, message, raw }] of findings.entries()) {
    if (rawOutput) console.log(`${file}:${line}: ${message}\n  ${raw}`);
    else if (index < ANNOTATION_LIMIT) {
      console.log(`::warning file=${escapeProperty(file)},line=${line}::${message}`);
    } else console.log(`${escapeProperty(file)}:${line}: ${message}`);
  }
  const unlisted = rawOutput ? 0 : Math.max(0, findings.length - ANNOTATION_LIMIT);
  const limit = `; GitHub shows ${ANNOTATION_LIMIT}, the other ${unlisted} are plain lines above`;
  console.log(`module boundary violations: ${findings.length}${unlisted > 0 ? limit : ""}`);
  if (strict && findings.length > 0) process.exitCode = 1;
}

main();
