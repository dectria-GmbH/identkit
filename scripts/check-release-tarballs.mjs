// Checks the release tarballs in a directory before they go to the publish job. It fails with
// exit 1 and one message per problem when:
//   - the directory does not hold exactly one tarball for each of the three packages,
//   - a tarball has no dist/ files,
//   - a package.json in a tarball holds a non-registry range (workspace:, catalog:, link:, file:),
//   - a peer range on another packed package does not admit the version in this release.
// Peer ranges on packed packages must be caret ranges (^X.Y.Z). That is all the packages use.
//
// Usage: node scripts/check-release-tarballs.mjs <directory>
import { execFileSync } from "node:child_process";
import { readdirSync } from "node:fs";
import { join } from "node:path";

const PACKAGES = ["identkit", "@identkit/web", "@identkit/react"];
const VERSION = /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$/;
const CARET = /^\^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$/;
// Protocols that a consumer cannot resolve from the registry. pnpm pack rewrites workspace: and
// catalog:; link: and file: point to a local path.
const NON_REGISTRY = /^(workspace|catalog|link|file):/;
const DEPENDENCY_FIELDS = [
  "dependencies",
  "devDependencies",
  "peerDependencies",
  "optionalDependencies",
];

const parts = (text, pattern) => pattern.exec(text)?.slice(1).map(Number) ?? null;

const compare = (a, b) => {
  for (let i = 0; i < 3; i += 1) if (a[i] !== b[i]) return a[i] - b[i];
  return 0;
};

/** The first version that a caret range excludes: ^1.2.3 -> 2.0.0, ^0.8.0 -> 0.9.0. */
function caretCeiling([major, minor, patch]) {
  if (major > 0) return [major + 1, 0, 0];
  if (minor > 0) return [0, minor + 1, 0];
  return [0, 0, patch + 1];
}

/** Null if the caret range admits the version, else the reason. */
function rangeProblem(range, version) {
  const base = parts(range, CARET);
  if (base === null) return `the range "${range}" is not a caret range of a plain version`;
  const actual = parts(version, VERSION);
  if (actual === null) return `the version "${version}" is not a plain version`;
  if (compare(actual, base) >= 0 && compare(actual, caretCeiling(base)) < 0) return null;
  return `the range "${range}" does not admit ${version}`;
}

const tar = (file, member) =>
  execFileSync("tar", ["-xzOf", file, member], { encoding: "utf8", maxBuffer: 64 * 1024 * 1024 });

const hasDist = (file) =>
  execFileSync("tar", ["-tzf", file], { encoding: "utf8", maxBuffer: 64 * 1024 * 1024 })
    .split("\n")
    .some((entry) => /^package\/dist\/.+[^/]$/.test(entry));

function readTarball(file) {
  return { file, manifest: JSON.parse(tar(file, "package/package.json")), hasDist: hasDist(file) };
}

/** Problems of a set of tarballs, as messages. */
export function releaseProblems(tarballs) {
  const problems = [];
  const byName = new Map();
  for (const { file, manifest } of tarballs) {
    if (byName.has(manifest.name)) problems.push(`two tarballs hold ${manifest.name}`);
    byName.set(manifest.name, manifest);
    if (!PACKAGES.includes(manifest.name))
      problems.push(`${file} holds unexpected ${manifest.name}`);
  }
  for (const name of PACKAGES) {
    if (!byName.has(name)) problems.push(`no tarball for ${name}`);
  }
  for (const { file, manifest, hasDist: dist } of tarballs) {
    const label = `${manifest.name}@${manifest.version}`;
    if (!dist) problems.push(`${label}: ${file} holds no dist/ files`);
    for (const field of DEPENDENCY_FIELDS) {
      for (const [dependency, range] of Object.entries(manifest[field] ?? {})) {
        if (NON_REGISTRY.test(String(range))) {
          problems.push(`${label}: ${field}.${dependency} is "${range}", not a registry range`);
        }
      }
    }
    for (const [dependency, range] of Object.entries(manifest.peerDependencies ?? {})) {
      const packed = byName.get(dependency);
      if (!packed) continue;
      const problem = rangeProblem(String(range), packed.version);
      if (problem) problems.push(`${label}: peer dependency ${dependency}: ${problem}`);
    }
  }
  return problems;
}

if (import.meta.main) {
  const directory = process.argv[2];
  if (!directory) {
    console.error("Usage: node scripts/check-release-tarballs.mjs <directory>");
    process.exit(2);
  }
  const files = readdirSync(directory)
    .filter((name) => name.endsWith(".tgz"))
    .toSorted()
    .map((name) => join(directory, name));
  const problems = releaseProblems(files.map(readTarball));
  for (const problem of problems) console.error(`release check: ${problem}`);
  if (problems.length > 0) process.exit(1);
  console.log(`release check: ${files.length} tarballs ok`);
}
