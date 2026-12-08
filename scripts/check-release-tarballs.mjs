// Checks the release tarball in a directory before it goes to the publish job. It fails with
// exit 1 and one message per problem when:
//   - the directory does not hold exactly one tarball, or the tarball is not `identkit`,
//   - the tarball lacks a file of the web or react entry (dist/web/index.js, dist/web/contract.js,
//     dist/react/index.js and the .d.ts of each),
//   - a dependency field of package.json holds a non-registry range (workspace:, catalog:,
//     link:, file:),
//   - react is not an optional peer dependency, or is a dependency,
//   - a target in `exports` is not in the tarball,
//   - an `identkit@^X.Y.Z` range in registry.json does not admit the version of the tarball: the
//     registry items would not install from the release.
//
// Usage: node scripts/check-release-tarballs.mjs <directory> [registry.json]
import { execFileSync } from "node:child_process";
import { readFileSync, readdirSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const NAME = "identkit";
const REQUIRED_FILES = [
  "dist/index.js",
  "dist/web/index.js",
  "dist/web/index.d.ts",
  "dist/web/contract.js",
  "dist/web/contract.d.ts",
  "dist/react/index.js",
  "dist/react/index.d.ts",
];
// Protocols that a consumer cannot resolve from the registry. pnpm pack rewrites workspace: and
// catalog:; link: and file: point to a local path.
const NON_REGISTRY = /^(workspace|catalog|link|file):/;
/** @typedef {[major: number, minor: number, patch: number]} Version */

const DEPENDENCY_FIELDS = [
  "dependencies",
  "devDependencies",
  "peerDependencies",
  "optionalDependencies",
];

/**
 * @param {string} flags
 * @param {string} file
 * @param {string[]} members
 */
const tar = (flags, file, ...members) =>
  execFileSync("tar", [flags, file, ...members], { encoding: "utf8", maxBuffer: 64 * 1024 * 1024 });

/**
 * The file targets of an `exports` map, in any nesting of conditions.
 * @param {unknown} value
 * @returns {string[]}
 */
function exportTargets(value) {
  if (typeof value === "string") return [value];
  if (value && typeof value === "object") return Object.values(value).flatMap(exportTargets);
  return [];
}

/**
 * The ranges of the `identkit` dependency in the items of a registry.json text.
 * @param {string} registryText
 * @returns {{ items: number, ranges: string[] }}
 */
export function registryRanges(registryText) {
  const prefix = `${NAME}@`;
  const items = JSON.parse(registryText).items;
  if (!Array.isArray(items) || items.length === 0) return { items: 0, ranges: [] };
  const ranges = items.flatMap((item) =>
    [...(item.dependencies ?? []), ...(item.devDependencies ?? [])]
      .filter((entry) => entry.startsWith(prefix))
      .map((entry) => entry.slice(prefix.length)),
  );
  return { items: items.length, ranges };
}

/**
 * @param {string} text
 * @param {RegExp} pattern
 * @returns {Version | undefined}
 */
const parse = (text, pattern) => {
  const match = pattern.exec(text);
  if (!match) return undefined;
  const [, major, minor, patch] = match;
  return [Number(major), Number(minor), Number(patch)];
};

/**
 * True if a caret range `^X.Y.Z` admits the version. Other range forms are not admitted.
 * @param {string} range
 * @param {string} version
 */
function caretAdmits(range, version) {
  const floor = parse(range, /^\^(\d+)\.(\d+)\.(\d+)$/);
  const actual = parse(version, /^(\d+)\.(\d+)\.(\d+)$/);
  if (!floor || !actual) return false;
  const [major, minor] = floor;
  const sameLine = major > 0 ? actual[0] === major : actual[0] === 0 && actual[1] === minor;
  return compare(actual, floor) >= 0 && sameLine;
}

/**
 * @param {Version} left
 * @param {Version} right
 */
function compare(left, right) {
  return left.reduce((result, part, index) => result || part - (right[index] ?? 0), 0);
}

/** @param {string} file */
function readTarball(file) {
  const entries = new Set(
    tar("-tzf", file)
      .split("\n")
      .filter((entry) => entry !== "" && !entry.endsWith("/")),
  );
  const manifest = JSON.parse(tar("-xzOf", file, "package/package.json"));
  return { file, manifest, entries };
}

/**
 * Problems of the release tarballs, as messages.
 * @param {ReturnType<typeof readTarball>[]} tarballs
 * @param {string} [registryText]
 * @returns {string[]}
 */
export function releaseProblems(tarballs, registryText) {
  const tarball = tarballs[0];
  if (tarballs.length !== 1 || tarball === undefined) {
    return [`expected exactly one tarball, found ${tarballs.length}`];
  }
  const { file, manifest, entries } = tarball;
  const problems = [];
  if (manifest.name !== NAME) problems.push(`${file} holds ${manifest.name}, expected ${NAME}`);
  const label = `${manifest.name}@${manifest.version}`;
  for (const path of REQUIRED_FILES) {
    if (!entries.has(`package/${path}`)) problems.push(`${label}: ${file} lacks ${path}`);
  }
  for (const field of DEPENDENCY_FIELDS) {
    for (const [dependency, range] of Object.entries(manifest[field] ?? {})) {
      if (NON_REGISTRY.test(String(range))) {
        problems.push(`${label}: ${field}.${dependency} is "${range}", not a registry range`);
      }
    }
  }
  if (manifest.dependencies?.react !== undefined) {
    problems.push(`${label}: react is a dependency, not an optional peer dependency`);
  }
  if (manifest.peerDependencies?.react === undefined) {
    problems.push(`${label}: react is no peer dependency`);
  } else if (manifest.peerDependenciesMeta?.react?.optional !== true) {
    problems.push(`${label}: the peer dependency react is not optional`);
  }
  if (registryText !== undefined) {
    const { items, ranges } = registryRanges(registryText);
    if (items === 0) problems.push(`${label}: registry.json has no items`);
    else if (ranges.length === 0) problems.push(`${label}: registry.json has no ${NAME} range`);
    for (const range of new Set(ranges)) {
      if (!caretAdmits(range, manifest.version)) {
        problems.push(
          `${label}: registry.json requires ${NAME}@${range}, not met by ${manifest.version}`,
        );
      }
    }
  }
  for (const target of exportTargets(manifest.exports)) {
    const path = target.replace(/^\.\//, "");
    if (!entries.has(`package/${path}`)) {
      problems.push(`${label}: exports target ${target} is not in ${file}`);
    }
  }
  return problems;
}

if (import.meta.main) {
  const directory = process.argv[2];
  if (!directory) {
    console.error("Usage: node scripts/check-release-tarballs.mjs <directory> [registry.json]");
    process.exit(2);
  }
  const files = readdirSync(directory)
    .filter((name) => name.endsWith(".tgz"))
    .toSorted()
    .map((name) => join(directory, name));
  const here = dirname(fileURLToPath(import.meta.url));
  const registry = resolve(process.argv[3] ?? join(here, "..", "registry.json"));
  const problems = releaseProblems(files.map(readTarball), readFileSync(registry, "utf8"));
  for (const problem of problems) console.error(`release check: ${problem}`);
  if (problems.length > 0) process.exit(1);
  console.log(`release check: ${files.length} tarball ok`);
}
