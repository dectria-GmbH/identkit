// Warns about dependencies whose newest release is a breaking update, in warn mode: it always
// exits 0. Each finding is a GitHub Actions warning annotation. Updates that semver does not
// treat as breaking are not reported. Breaking means a new major, or for 0.x a new minor, or for
// 0.0.x a new patch.
//
// If the check itself cannot run (pnpm missing, crashed, timed out, or printed no JSON), it
// prints a "skipped" warning instead of a clean result, so a broken check is visible.
//
// Usage: node scripts/warn-outdated-majors.mjs [--input <file>]. Without --input it runs
// `pnpm outdated --format json`. The file holds the same JSON, for tests and local checks.
// WARN_OUTDATED_TIMEOUT_MS overrides the 120 s limit for pnpm.
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";

const VERSION =
  /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/;
// A package name is safe inside an annotation message when it has the shape of an npm name.
const SAFE_NAME = /^(@[a-z0-9-~][a-z0-9-._~]*\/)?[a-z0-9-~][a-z0-9-._~]*$/;
const DEFAULT_TIMEOUT_MS = 120_000;

/**
 * The part of a version that semver treats as breaking: [major], [0, minor] or [0, 0, patch].
 * @param {unknown} version
 * @returns {number[] | null}
 */
function breakingPart(version) {
  const match = VERSION.exec(typeof version === "string" ? version : "");
  if (!match) return null;
  const [major, minor, patch] = [Number(match[1]), Number(match[2]), Number(match[3])];
  if (major > 0) return [major];
  return minor > 0 ? [0, minor] : [0, 0, patch];
}

/**
 * True when `latest` is a higher breaking part than `current`.
 * @param {unknown} current
 * @param {unknown} latest
 */
function isBreakingUpdate(current, latest) {
  const from = breakingPart(current);
  const to = breakingPart(latest);
  if (from === null || to === null) return false;
  for (let i = 0; i < Math.max(from.length, to.length); i += 1) {
    const a = from[i] ?? 0;
    const b = to[i] ?? 0;
    if (a !== b) return b > a;
  }
  return false;
}

/**
 * Text that is safe inside a workflow command message.
 * @param {unknown} text
 */
const escapeData = (text) =>
  String(text).replaceAll("%", "%25").replaceAll("\r", "%0D").replaceAll("\n", "%0A");

/**
 * The entries of `pnpm outdated --format json` whose latest version is a breaking update.
 * @param {Record<string, { current?: unknown, latest?: unknown } | undefined>} outdated
 */
function breakingUpdates(outdated) {
  /** @type {{ name: string, current: unknown, latest: unknown }[]} */
  const found = [];
  for (const [name, entry] of Object.entries(outdated)) {
    if (!SAFE_NAME.test(name)) continue;
    if (!isBreakingUpdate(entry?.current, entry?.latest)) continue;
    found.push({ name, current: entry?.current, latest: entry?.latest });
  }
  return found;
}

/**
 * The JSON text of the outdated report, or a reason when it cannot be read.
 * @param {string[]} args
 * @returns {{ text: string, reason?: undefined } | { reason: string, text?: undefined }}
 */
function readOutdated(args) {
  const inputAt = args.indexOf("--input");
  if (inputAt !== -1) {
    try {
      return { text: readFileSync(args[inputAt + 1] ?? "", "utf8") };
    } catch {
      return { reason: "the input file cannot be read" };
    }
  }
  const timeout = Number(process.env.WARN_OUTDATED_TIMEOUT_MS) || DEFAULT_TIMEOUT_MS;
  const run = spawnSync("pnpm", ["outdated", "--format", "json"], {
    encoding: "utf8",
    stdio: ["ignore", "pipe", "ignore"],
    timeout,
  });
  if (run.error) return { reason: "pnpm did not run to the end" };
  // pnpm exits 1 when anything is outdated, with the JSON on stdout. Any other failure has none.
  if (run.status !== 0 && !(run.stdout ?? "").trim()) {
    return { reason: `pnpm outdated exited ${run.status} without output` };
  }
  return { text: run.stdout ?? "" };
}

/** @param {string | undefined} reason */
function skip(reason) {
  console.log(`::warning title=Outdated majors skipped::${escapeData(reason)}`);
}

function main() {
  const { text, reason } = readOutdated(process.argv.slice(2));
  if (text === undefined) return skip(reason);
  let outdated;
  try {
    outdated = text.trim() === "" ? {} : (JSON.parse(text) ?? {});
  } catch {
    return skip("pnpm outdated gave no readable JSON");
  }
  if (typeof outdated !== "object" || Array.isArray(outdated)) {
    return skip("pnpm outdated gave JSON of an unexpected shape");
  }
  const updates = breakingUpdates(outdated);
  for (const { name, current, latest } of updates) {
    const message = `${name} ${String(current)} has a breaking release ${String(latest)}; update it or add an ADR`;
    console.log(`::warning title=Outdated major::${escapeData(message)}`);
  }
  console.log(`outdated majors: ${updates.length}`);
}

main();
