import { spawnSync } from "node:child_process";
import { chmodSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, describe, expect, it } from "vitest";

const dir = mkdtempSync(join(tmpdir(), "identkit-outdated-"));
afterAll(() => {
  rmSync(dir, { recursive: true, force: true });
});

let counter = 0;
const next = () => `${(counter += 1)}`;

function parse(result: { status: number | null; stdout: string }) {
  return { status: result.status, lines: result.stdout.trimEnd().split("\n") };
}

/** Runs the script on a report file. */
function run(report: string | object) {
  const file = join(dir, `${next()}.json`);
  writeFileSync(file, typeof report === "string" ? report : JSON.stringify(report));
  return parse(
    spawnSync(process.execPath, ["scripts/warn-outdated-majors.mjs", "--input", file], {
      encoding: "utf8",
    }),
  );
}

/** Runs the script with a fake `pnpm` first on PATH; no fake means no pnpm at all. */
function runWithPnpm(fake: string | null, env: Record<string, string> = {}) {
  const bin = join(dir, `bin-${next()}`);
  mkdirSync(bin);
  if (fake !== null) {
    const file = join(bin, "pnpm");
    writeFileSync(file, `#!/bin/sh\n${fake}\n`);
    chmodSync(file, 0o755);
  }
  return parse(
    spawnSync(process.execPath, ["scripts/warn-outdated-majors.mjs"], {
      encoding: "utf8",
      env: { PATH: bin, ...env },
    }),
  );
}

const warning = (name: string, current: string, latest: string) =>
  `::warning title=Outdated major::${name} ${current} has a breaking release ${latest}; ` +
  "update it or add an ADR";

const skipped = (reason: string) => `::warning title=Outdated majors skipped::${reason}`;

describe("warn-outdated-majors", () => {
  it("warns about a dependency whose latest release is a new major", () => {
    const { status, lines } = run({ "@types/node": { current: "24.19.2", latest: "26.6.11" } });
    expect(status).toBe(0);
    expect(lines).toEqual([warning("@types/node", "24.19.2", "26.6.11"), "outdated majors: 1"]);
  });

  it("stays quiet for minor and patch updates", () => {
    const { status, lines } = run({
      vitest: { current: "5.1.1", latest: "5.1.2" },
      oxlint: { current: "1.94.0", latest: "1.96.0" },
    });
    expect(status).toBe(0);
    expect(lines).toEqual(["outdated majors: 0"]);
  });

  it("stays quiet when nothing is outdated", () => {
    expect(run({}).lines).toEqual(["outdated majors: 0"]);
    expect(run("null").lines).toEqual(["outdated majors: 0"]);
  });

  describe("versions below 1.0.0", () => {
    it("treats a new minor of a 0.x package as breaking", () => {
      expect(run({ kysely: { current: "0.28.0", latest: "0.29.9" } }).lines).toEqual([
        warning("kysely", "0.28.0", "0.29.9"),
        "outdated majors: 1",
      ]);
    });

    it("stays quiet for a patch of a 0.x package", () => {
      expect(run({ kysely: { current: "0.29.1", latest: "0.29.9" } }).lines).toEqual([
        "outdated majors: 0",
      ]);
    });

    it("treats a new patch of a 0.0.x package as breaking", () => {
      expect(run({ tiny: { current: "0.0.3", latest: "0.0.4" } }).lines).toEqual([
        warning("tiny", "0.0.3", "0.0.4"),
        "outdated majors: 1",
      ]);
    });

    it("treats the step from 0.x to 1.0 as breaking", () => {
      expect(run({ lib: { current: "0.9.0", latest: "1.0.0" } }).lines).toEqual([
        warning("lib", "0.9.0", "1.0.0"),
        "outdated majors: 1",
      ]);
    });
  });

  it("reads versions with a pre-release or build part", () => {
    expect(run({ lib: { current: "1.2.3-rc.1", latest: "2.0.0+build.5" } }).lines).toEqual([
      warning("lib", "1.2.3-rc.1", "2.0.0+build.5"),
      "outdated majors: 1",
    ]);
  });

  it("ignores an entry without a latest version or with a version it cannot read", () => {
    const { status, lines } = run({
      gone: { current: "1.0.0" },
      workspace: { current: "workspace:*", latest: "2.0.0" },
      leading: { current: "1.0.0", latest: "02.0.0" },
    });
    expect(status).toBe(0);
    expect(lines).toEqual(["outdated majors: 0"]);
  });

  it("does not let a version string or package name inject a workflow command", () => {
    const { status, lines } = run({
      lib: { current: "1.0.0", latest: "2.0.0\n::error::pwned" },
      other: { current: "1.0.0\r::error::pwned", latest: "2.0.0" },
      "evil::name\n::error::x": { current: "1.0.0", latest: "2.0.0" },
    });
    expect(status).toBe(0);
    expect(lines).toEqual(["outdated majors: 0"]);
  });

  describe("when the check cannot run", () => {
    it("warns when the input is not JSON", () => {
      const { status, lines } = run("not json");
      expect(status).toBe(0);
      expect(lines).toEqual([skipped("pnpm outdated gave no readable JSON")]);
    });

    it("warns when the JSON has an unexpected shape", () => {
      expect(run("[1]").lines).toEqual([skipped("pnpm outdated gave JSON of an unexpected shape")]);
    });

    it("warns when pnpm is missing", () => {
      const { status, lines } = runWithPnpm(null);
      expect(status).toBe(0);
      expect(lines).toEqual([skipped("pnpm did not run to the end")]);
    });

    it("warns when pnpm crashes without output", () => {
      const { status, lines } = runWithPnpm("exit 3");
      expect(status).toBe(0);
      expect(lines).toEqual([skipped("pnpm outdated exited 3 without output")]);
    });

    it("warns when pnpm prints something that is not JSON", () => {
      expect(runWithPnpm("echo 'ERR_PNPM_REGISTRY' ; exit 1").lines).toEqual([
        skipped("pnpm outdated gave no readable JSON"),
      ]);
    });

    it("warns when pnpm runs past the time limit", () => {
      const { status, lines } = runWithPnpm("exec /bin/sleep 5", {
        WARN_OUTDATED_TIMEOUT_MS: "200",
      });
      expect(status).toBe(0);
      expect(lines).toEqual([skipped("pnpm did not run to the end")]);
    });

    it("reports findings when pnpm exits 1 with JSON, as it does for outdated packages", () => {
      const json = '{"kysely":{"current":"0.28.0","latest":"0.29.9"}}';
      expect(runWithPnpm(`echo '${json}'; exit 1`).lines).toEqual([
        warning("kysely", "0.28.0", "0.29.9"),
        "outdated majors: 1",
      ]);
    });

    it("stays quiet when pnpm exits 0 with an empty report", () => {
      expect(runWithPnpm("echo '{}'").lines).toEqual(["outdated majors: 0"]);
    });
  });
});
