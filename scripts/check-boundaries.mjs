// Checks the module boundaries of the repository with oxlint and the rules of
// .oxlintrc.boundaries.json: import cycles and value cycles in src/, what src/ may import, what
// the store adapters may import, and how packages/, registry/ and apps/ reach identkit.
//
// Usage: node scripts/check-boundaries.mjs [--strict] [--raw] [--root <dir>]
// Warn mode, the default, reports each violation and exits 0. With --strict a violation, or a
// check that could not run, exits 1, so a later switch to a blocking check is one flag. --root
// checks another tree that holds its own copy of the config (the self-test fixtures).
// Each finding is a GitHub Actions warning annotation on its line.
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { dirname, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const CONFIG = ".oxlintrc.boundaries.json";
const TARGETS = ["src", "packages", "registry", "apps"];
const CYCLE_RULE = "import(no-cycle)";
const CYCLE_MESSAGE =
  "import cycle: this import closes a cycle of value imports; extract shared code";
const RESTRICTED_RULE = "eslint(no-restricted-imports)";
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
// script prints fixed text only: a message from the config, a message of this file, and the file
// path in the `file=` property of a warning. Property escaping keeps the path inside its
// property, and each "##[" in it is broken up. Raw output prints the oxlint text unchanged, for
// local debugging. The same escaping is in warn-style.mjs.
const escapeProperty = (text) =>
  String(text)
    .replaceAll("%", "%25")
    .replaceAll("\r", "%0D")
    .replaceAll("\n", "%0A")
    .replaceAll(":", "%3A")
    .replaceAll(",", "%2C")
    .replaceAll("##[", "#%23[");

/** Prints a note, as a warning annotation or, in raw output, as plain text. */
function note(text) {
  console.log(rawOutput ? text : `::warning::${text}`);
}

/** The messages of the config. Only these, never oxlint text, reach the CI output. */
function configMessages() {
  const config = JSON.parse(readFileSync(resolve(root, CONFIG), "utf8"));
  const messages = new Set();
  for (const override of config.overrides ?? []) {
    for (const [, setting] of Object.entries(override.rules ?? {})) {
      for (const pattern of setting?.[1]?.patterns ?? []) messages.add(pattern.message);
    }
  }
  return messages;
}

/** The fixed text for one oxlint diagnostic. */
function messageOf(diagnostic, trusted) {
  if (diagnostic.code === CYCLE_RULE) return CYCLE_MESSAGE;
  if (diagnostic.code === RESTRICTED_RULE && trusted.has(diagnostic.help)) return diagnostic.help;
  return GENERIC_MESSAGE;
}

/** The diagnostics of oxlint, or null with a fixed reason if the run failed. */
function runOxlint() {
  const bin = resolve(toolRoot, "node_modules/.bin/oxlint");
  const run = spawnSync(bin, ["-c", CONFIG, "--format", "json", ...TARGETS], {
    cwd: root,
    encoding: "utf8",
    maxBuffer: 64 * 1024 * 1024,
    stdio: ["ignore", "pipe", "ignore"],
  });
  if (run.error || run.status !== 0) return { reason: "oxlint did not finish" };
  try {
    const { diagnostics } = JSON.parse(run.stdout);
    return Array.isArray(diagnostics) ? { diagnostics } : { reason: "oxlint output has no list" };
  } catch {
    return { reason: "oxlint output is not JSON" };
  }
}

function main() {
  const result = runOxlint();
  if (result.reason !== undefined) {
    note(`module boundaries skipped: ${result.reason}`);
    process.exitCode = strict ? 1 : 0;
    return;
  }
  const trusted = configMessages();
  const findings = result.diagnostics
    .map((diagnostic) => ({
      file: relative(root, resolve(root, String(diagnostic.filename))),
      line: Number(diagnostic.labels?.[0]?.span?.line ?? 1),
      message: messageOf(diagnostic, trusted),
      raw: `${diagnostic.message} (${diagnostic.help})`,
    }))
    .toSorted((a, b) => a.file.localeCompare(b.file) || a.line - b.line);
  for (const { file, line, message, raw } of findings) {
    if (rawOutput) console.log(`${file}:${line}: ${message}\n  ${raw}`);
    else console.log(`::warning file=${escapeProperty(file)},line=${line}::${message}`);
  }
  console.log(`module boundary violations: ${findings.length}`);
  if (strict && findings.length > 0) process.exitCode = 1;
}

main();
