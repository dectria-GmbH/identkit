import { execFileSync, spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { afterAll, describe, expect, it } from "vitest";

const root = mkdtempSync(join(tmpdir(), "identkit-release-"));
afterAll(() => {
  rmSync(root, { recursive: true, force: true });
});

type Manifest = Record<string, unknown>;
interface Release {
  /** The files of the tarball, relative to the package root. */
  files: string[];
  manifest: Manifest;
}

const FILES = [
  "dist/index.js",
  "dist/index.d.ts",
  "dist/web/index.js",
  "dist/web/index.d.ts",
  "dist/web/contract.js",
  "dist/web/contract.d.ts",
  "dist/react/index.js",
  "dist/react/index.d.ts",
];

const valid = (): Release => ({
  files: [...FILES],
  manifest: {
    name: "identkit",
    version: "0.9.0",
    exports: {
      ".": { types: "./dist/index.d.ts", default: "./dist/index.js" },
      "./web": { types: "./dist/web/index.d.ts", default: "./dist/web/index.js" },
      "./web/contract": { types: "./dist/web/contract.d.ts", default: "./dist/web/contract.js" },
      "./react": { types: "./dist/react/index.d.ts", default: "./dist/react/index.js" },
    },
    dependencies: { zod: "4.6.7" },
    peerDependencies: { react: "^19.0.0" },
    peerDependenciesMeta: { react: { optional: true } },
  },
});

let counter = 0;

/** Packs the release into a tarball in a new directory, like `npm pack` does. */
function build(...releases: Release[]): string {
  counter += 1;
  const out = join(root, `release-${counter}`);
  mkdirSync(out);
  for (const [index, { files, manifest }] of releases.entries()) {
    const source = join(root, `source-${counter}-${index}`);
    mkdirSync(join(source, "package"), { recursive: true });
    writeFileSync(join(source, "package", "package.json"), JSON.stringify(manifest));
    for (const file of files) {
      mkdirSync(dirname(join(source, "package", file)), { recursive: true });
      writeFileSync(join(source, "package", file), "export {};\n");
    }
    execFileSync("tar", ["-czf", join(out, `release-${index}.tgz`), "package"], { cwd: source });
  }
  return out;
}

/** A registry.json whose items require the given identkit ranges, as a file. */
function registry(...ranges: string[]): string {
  counter += 1;
  const file = join(root, `registry-${counter}.json`);
  const items = ranges.map((range) => ({ dependencies: [`identkit@${range}`, "cn@^0.5.2"] }));
  writeFileSync(file, JSON.stringify({ items }));
  return file;
}

/** Checks against a registry.json that admits 0.9.0, so a case fails only for its own reason. */
function check(...releases: Release[]) {
  return run(releases, registry("^0.9.0"));
}

/** Checks against `registryFile`, or against the registry.json of the repository. */
function run(releases: Release[], registryFile?: string) {
  const result = spawnSync(
    process.execPath,
    [
      "scripts/check-release-tarballs.mjs",
      build(...releases),
      ...(registryFile ? [registryFile] : []),
    ],
    {
      encoding: "utf8",
    },
  );
  return { status: result.status, stderr: result.stderr, stdout: result.stdout };
}

describe("check-release-tarballs", () => {
  it("accepts the root package with the web and react entries", () => {
    const result = check(valid());
    expect(result.status).toBe(0);
    expect(result.stdout).toContain("1 tarball ok");
  });

  it.each(["dist/web/index.js", "dist/web/contract.js", "dist/react/index.js"])(
    "fails when %s is missing",
    (file) => {
      const release = valid();
      release.files = release.files.filter((entry) => entry !== file);
      const result = check(release);
      expect(result.status).toBe(1);
      expect(result.stderr).toContain(`lacks ${file}`);
    },
  );

  it.each(["dist/web/index.d.ts", "dist/web/contract.d.ts", "dist/react/index.d.ts"])(
    "fails when the declaration file %s is missing",
    (file) => {
      const release = valid();
      release.files = release.files.filter((entry) => entry !== file);
      const result = check(release);
      expect(result.status).toBe(1);
      expect(result.stderr).toContain(`lacks ${file}`);
    },
  );

  it("fails when an exports target is not in the tarball", () => {
    const release = valid();
    release.manifest.exports = {
      ...(release.manifest.exports as object),
      "./extra": { types: "./dist/extra.d.ts", default: "./dist/extra.js" },
    };
    const result = check(release);
    expect(result.status).toBe(1);
    expect(result.stderr).toContain("exports target ./dist/extra.js is not in");
    expect(result.stderr).toContain("exports target ./dist/extra.d.ts is not in");
  });

  it("fails on a workspace range in any dependency field", () => {
    const release = valid();
    release.manifest.devDependencies = { kysely: "workspace:*" };
    const result = check(release);
    expect(result.status).toBe(1);
    expect(result.stderr).toContain('devDependencies.kysely is "workspace:*", not a registry');
  });

  it("fails on a workspace range in peerDependencies", () => {
    const release = valid();
    release.manifest.peerDependencies = { react: "workspace:^" };
    const result = check(release);
    expect(result.status).toBe(1);
    expect(result.stderr).toContain('peerDependencies.react is "workspace:^"');
  });

  it.each(["catalog:", "catalog:default", "link:../core", "file:../core"])(
    "fails on the range %s",
    (range) => {
      const release = valid();
      release.manifest.dependencies = { zod: range };
      const result = check(release);
      expect(result.status).toBe(1);
      expect(result.stderr).toContain(`dependencies.zod is "${range}"`);
    },
  );

  it("fails when react is a dependency", () => {
    const release = valid();
    release.manifest.dependencies = { zod: "4.6.7", react: "^19.0.0" };
    const result = check(release);
    expect(result.status).toBe(1);
    expect(result.stderr).toContain("react is a dependency");
  });

  it("fails when react is a required peer dependency", () => {
    const release = valid();
    release.manifest.peerDependenciesMeta = {};
    const result = check(release);
    expect(result.status).toBe(1);
    expect(result.stderr).toContain("the peer dependency react is not optional");
  });

  it("fails when react is no peer dependency", () => {
    const release = valid();
    release.manifest.peerDependencies = {};
    const result = check(release);
    expect(result.status).toBe(1);
    expect(result.stderr).toContain("react is no peer dependency");
  });

  it("fails on a tarball of another package", () => {
    const release = valid();
    release.manifest.name = "@identkit/web";
    const result = check(release);
    expect(result.status).toBe(1);
    expect(result.stderr).toContain("holds @identkit/web, expected identkit");
  });

  it("fails when the directory holds two tarballs", () => {
    const result = check(valid(), valid());
    expect(result.status).toBe(1);
    expect(result.stderr).toContain("expected exactly one tarball, found 2");
  });

  it("fails when the directory holds no tarball", () => {
    const result = check();
    expect(result.status).toBe(1);
    expect(result.stderr).toContain("expected exactly one tarball, found 0");
  });

  it.each(["^0.8.0", "^1.0.0", "~0.9.0"])(
    "fails when registry.json requires identkit@%s and the release is 0.9.0",
    (range) => {
      const result = run([valid()], registry("^0.9.0", range));
      expect(result.status).toBe(1);
      expect(result.stderr).toContain(`registry.json requires identkit@${range}`);
    },
  );

  it.each(["0.9.0", "0.9.5"])("accepts release %s for registry.json at ^0.9.0", (version) => {
    const release = valid();
    release.manifest.version = version;
    const result = run([release], registry("^0.9.0"));
    expect(result.stderr).toBe("");
    expect(result.status).toBe(0);
  });

  it("fails when registry.json has no items", () => {
    const file = join(root, "registry-empty.json");
    writeFileSync(file, JSON.stringify({ items: [] }));
    const result = run([valid()], file);
    expect(result.status).toBe(1);
    expect(result.stderr).toContain("registry.json has no items");
  });

  it("fails when registry.json has no identkit range", () => {
    const file = join(root, "registry-no-range.json");
    writeFileSync(file, JSON.stringify({ items: [{ dependencies: ["cn@^0.5.2"] }] }));
    const result = run([valid()], file);
    expect(result.status).toBe(1);
    expect(result.stderr).toContain("registry.json has no identkit range");
  });

  it("fails when a range in devDependencies does not admit the release", () => {
    const file = join(root, "registry-dev.json");
    const items = [{ dependencies: ["identkit@^0.9.0"], devDependencies: ["identkit@^9.0.0"] }];
    writeFileSync(file, JSON.stringify({ items }));
    const result = run([valid()], file);
    expect(result.status).toBe(1);
    expect(result.stderr).toContain("registry.json requires identkit@^9.0.0");
  });

  it("fails on a 0.8.1 release against the repository registry.json", () => {
    const release = valid();
    release.manifest.version = "0.8.1";
    const result = run([release]);
    expect(result.status).toBe(1);
    expect(result.stderr).toMatch(/registry\.json requires identkit@\S+, not met by 0\.8\.1/);
  });

  it("the repository registry.json admits the version in package.json", () => {
    const release = valid();
    const { version } = JSON.parse(readFileSync("package.json", "utf8")) as { version: string };
    release.manifest.version = version;
    const result = run([release]);
    expect(result.stderr).toBe("");
    expect(result.status).toBe(0);
  });
});
