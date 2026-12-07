import { execFileSync, spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, describe, expect, it } from "vitest";

const root = mkdtempSync(join(tmpdir(), "identkit-release-"));
afterAll(() => {
  rmSync(root, { recursive: true, force: true });
});

type Manifest = Record<string, unknown>;
type Release = Record<string, { manifest: Manifest; dist?: boolean }>;

const valid = (): Release => ({
  identkit: { manifest: { name: "identkit", version: "0.8.0" } },
  "identkit-web": {
    manifest: {
      name: "@identkit/web",
      version: "0.1.0",
      peerDependencies: { identkit: "^0.8.0" },
      devDependencies: { identkit: "0.8.0" },
    },
  },
  "identkit-react": {
    manifest: {
      name: "@identkit/react",
      version: "0.1.0",
      peerDependencies: { "@identkit/web": "^0.1.0", react: "^19.0.0" },
    },
  },
});

let counter = 0;

/** Packs each entry of the release into a tarball, like `npm pack` does. */
function build(release: Release): string {
  counter += 1;
  const out = join(root, `release-${counter}`);
  mkdirSync(out);
  for (const [file, { manifest, dist = true }] of Object.entries(release)) {
    const source = join(root, `source-${counter}-${file}`);
    mkdirSync(join(source, "package", "dist"), { recursive: true });
    writeFileSync(join(source, "package", "package.json"), JSON.stringify(manifest));
    if (dist) writeFileSync(join(source, "package", "dist", "index.js"), "export {};\n");
    const entries = dist ? ["package/package.json", "package/dist"] : ["package/package.json"];
    execFileSync(
      "tar",
      ["-czf", join(out, `${file}-${String(manifest.version)}.tgz`), ...entries],
      {
        cwd: source,
      },
    );
  }
  return out;
}

function check(release: Release) {
  const result = spawnSync(
    process.execPath,
    ["scripts/check-release-tarballs.mjs", build(release)],
    {
      encoding: "utf8",
    },
  );
  return { status: result.status, stderr: result.stderr, stdout: result.stdout };
}

describe("check-release-tarballs", () => {
  it("accepts the three packages with matching ranges", () => {
    const result = check(valid());
    expect(result.status).toBe(0);
    expect(result.stdout).toContain("3 tarballs ok");
  });

  it("fails on a workspace range in any dependency field", () => {
    const release = valid();
    release["identkit-web"]!.manifest.devDependencies = { identkit: "workspace:*" };
    const result = check(release);
    expect(result.status).toBe(1);
    expect(result.stderr).toContain('devDependencies.identkit is "workspace:*", not a registry');
  });

  it("fails on a workspace range in peerDependencies", () => {
    const release = valid();
    release["identkit-web"]!.manifest.peerDependencies = { identkit: "workspace:^" };
    const result = check(release);
    expect(result.status).toBe(1);
    expect(result.stderr).toContain('peerDependencies.identkit is "workspace:^"');
  });

  it.each(["catalog:", "catalog:default", "link:../core", "file:../core"])(
    "fails on the range %s",
    (range) => {
      const release = valid();
      release["identkit-web"]!.manifest.dependencies = { zod: range };
      const result = check(release);
      expect(result.status).toBe(1);
      expect(result.stderr).toContain(`dependencies.zod is "${range}"`);
    },
  );

  it("fails on a second tarball for the same package", () => {
    const release = valid();
    release["identkit-web-copy"] = {
      manifest: {
        name: "@identkit/web",
        version: "0.1.1",
        peerDependencies: { identkit: "^0.8.0" },
      },
    };
    const result = check(release);
    expect(result.status).toBe(1);
    expect(result.stderr).toContain("two tarballs hold @identkit/web");
  });

  it("fails on a tarball of an unexpected package", () => {
    const release = valid();
    release["other"] = { manifest: { name: "@identkit/other", version: "0.1.0" } };
    const result = check(release);
    expect(result.status).toBe(1);
    expect(result.stderr).toContain("holds unexpected @identkit/other");
  });

  it("fails on a tarball without dist files", () => {
    const release = valid();
    release["identkit-react"]!.dist = false;
    const result = check(release);
    expect(result.status).toBe(1);
    expect(result.stderr).toContain("@identkit/react@0.1.0");
    expect(result.stderr).toContain("holds no dist/ files");
  });

  it("fails when the identkit peer range does not admit the root version", () => {
    const release = valid();
    release["identkit-web"]!.manifest.peerDependencies = { identkit: "^0.9.0" };
    const result = check(release);
    expect(result.status).toBe(1);
    expect(result.stderr).toContain('the range "^0.9.0" does not admit 0.8.0');
  });

  it("fails when the web peer range of react does not admit the web version", () => {
    const release = valid();
    release["identkit-react"]!.manifest.peerDependencies = { "@identkit/web": "^0.2.0" };
    const result = check(release);
    expect(result.status).toBe(1);
    expect(result.stderr).toContain('the range "^0.2.0" does not admit 0.1.0');
  });

  it("fails on a peer range on a packed package that is not a caret range", () => {
    const release = valid();
    release["identkit-web"]!.manifest.peerDependencies = { identkit: ">=0.8.0" };
    const result = check(release);
    expect(result.status).toBe(1);
    expect(result.stderr).toContain("is not a caret range");
  });

  it("fails when a package has no tarball", () => {
    const release = valid();
    delete release["identkit-react"];
    const result = check(release);
    expect(result.status).toBe(1);
    expect(result.stderr).toContain("no tarball for @identkit/react");
  });

  it("admits the upper end of a caret range and refuses the next breaking version", () => {
    const release = valid();
    release.identkit!.manifest.version = "0.8.9";
    expect(check(release).status).toBe(0);
    release.identkit!.manifest.version = "0.9.0";
    expect(check(release).status).toBe(1);
  });
});
