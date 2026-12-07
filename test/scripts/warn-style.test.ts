import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

const script = resolve("scripts/warn-style.mjs");
let repo: string;

function git(...args: string[]) {
  const result = spawnSync(
    "git",
    ["-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false", ...args],
    { cwd: repo, encoding: "utf8" },
  );
  if (result.status !== 0) throw new Error(`git ${args.join(" ")}: ${result.stderr}`);
  return result.stdout.trim();
}

/** Commits an empty change with the given message and returns its short sha. */
function commit(message: string) {
  git("commit", "--allow-empty", "-m", message);
  return git("rev-parse", "--short", "HEAD");
}

function run(args: string[], env: Record<string, string> = {}) {
  const result = spawnSync(process.execPath, [script, ...args], {
    cwd: repo,
    encoding: "utf8",
    env: { PATH: process.env.PATH ?? "", ...env },
  });
  return { status: result.status, lines: result.stdout.trimEnd().split("\n") };
}

beforeAll(() => {
  repo = mkdtempSync(join(tmpdir(), "identkit-warn-style-"));
  git("init", "-q", "-b", "main");
  writeFileSync(join(repo, "a.txt"), "a\n");
  git("add", "a.txt");
  git("commit", "-q", "-m", "chore: start");
});

afterAll(() => {
  rmSync(repo, { recursive: true, force: true });
});

describe("warn-style commit messages", () => {
  it("is silent for a clean range", () => {
    git("tag", "clean-base");
    commit("fix(scope): keep the subject short\n\nA short body line.");
    const { status, lines } = run(["--raw", "clean-base"]);
    expect(status).toBe(0);
    expect(lines).toEqual([
      "style warnings: 0 on lines and commit messages added since clean-base",
    ]);
  });

  it("warns about a long body line with the short sha and the line number", () => {
    git("tag", "long-base");
    const sha = commit(`feat: add a thing\n\nfirst line\n${"x".repeat(120)}`);
    const { status, lines } = run(["--raw", "long-base"]);
    expect(status).toBe(0);
    expect(lines[0]).toBe(`${sha}:4: 120 characters, over 100`);
  });

  it("warns about a subject that is not a lowercase conventional subject", () => {
    git("tag", "subject-base");
    const bad = commit("Add a thing");
    const upper = commit("feat: Add a thing");
    const ok = commit("feat(api)!: add a thing");
    const { lines } = run(["--raw", "subject-base"]);
    expect(lines).toContain(`${bad}:1: subject is not \`type(scope): lowercase description\``);
    expect(lines).toContain(`${upper}:1: subject is not \`type(scope): lowercase description\``);
    expect(lines.some((line) => line.startsWith(ok))).toBe(false);
  });

  it("skips a merge commit with a long message", () => {
    git("tag", "merge-base");
    git("checkout", "-q", "-b", "topic");
    commit("fix: topic work");
    git("checkout", "-q", "main");
    commit("fix: main work");
    git("merge", "--no-ff", "-m", "Merge branch topic".padEnd(130, "x"), "topic");
    const { lines } = run(["--raw", "merge-base", "HEAD"]);
    expect(lines).toEqual([
      `style warnings: 0 on lines and commit messages added since merge-base`,
    ]);
  });

  it("prints an annotation with fixed text in CI", () => {
    git("tag", "ci-base");
    const sha = commit(`fix: tidy up\n\n${"y".repeat(101)}`);
    const { status, lines } = run(["ci-base"], { GITHUB_ACTIONS: "true" });
    expect(status).toBe(0);
    expect(lines[0]).toBe(`::warning title=${sha}::line 3: 101 characters, over 100`);
  });

  it("reports an unknown base as a note and exits 0", () => {
    const { status, lines } = run(["no-such-ref"], { GITHUB_ACTIONS: "true" });
    expect(status).toBe(0);
    expect(lines).toContain("::warning::commit message warnings skipped: git exited 128");
  });

  it("reports an unknown base in raw mode and exits 0", () => {
    const { status, lines } = run(["--raw", "no-such-ref"]);
    expect(status).toBe(0);
    expect(lines.some((line) => line.startsWith("commit message warnings skipped:"))).toBe(true);
  });

  it("does not report a commit after head", () => {
    git("tag", "head-base");
    commit("fix: inside the range");
    const head = git("rev-parse", "HEAD");
    const later = commit("Later commit that is not in the range");
    const { lines } = run(["--raw", "head-base", head]);
    expect(lines.some((line) => line.startsWith(later))).toBe(false);
    expect(lines).toEqual(["style warnings: 0 on lines and commit messages added since head-base"]);
  });

  it("prints only fixed text for a hostile commit message in CI", () => {
    git("tag", "hostile-base");
    commit("::error::boom %0A ##[error] \x1b[31mred");
    commit(
      `fix: tidy\n\n::error::boom\n%0A::error::again\n##[error]x\n\x1b[31m${"z".repeat(120)}\x1b[0m`,
    );
    const { status, lines } = run(["hostile-base"], { GITHUB_ACTIONS: "true" });
    expect(status).toBe(0);
    expect(lines.length).toBeGreaterThan(2);
    for (const line of lines) {
      expect(line).toMatch(/^(::warning title=[0-9a-f]+::line \d+: |style warnings:)/);
      expect(line).not.toContain("::error::");
      expect(line).not.toContain("\x1b");
    }
  });

  it("skips with a note when head looks like an option", () => {
    const { status, lines } = run(["main", "--x"], { GITHUB_ACTIONS: "true" });
    expect(status).toBe(0);
    expect(lines).toEqual(["::warning::style warnings skipped: the base looks like an option"]);
  });
});
