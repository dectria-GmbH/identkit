// Warns about added lines and commit messages that break style rules, in warn mode: it always exits 0.
// - a line over 100 characters in src/, test/ or README.md (README table rows and the generated
//   src/d1/migrations-sql.ts excluded);
// - a review id in a test name or a comment in src/ or test/ ("review r2", "of the review",
//   "Probe P1", "R3-N1", or a test name that starts with an id such as "M1:" or "row 4:");
// - a commit message line over 100 characters, or a subject that is not
//   "type(scope): description" with a lowercase description. Merge commits are skipped.
//
// Usage: node scripts/warn-style.mjs [--raw] [base [head]]. The file checks compare `base` (default
// origin/main) with the working tree. The commit checks read the commits in base..head (head
// defaults to HEAD). Each finding is a GitHub Actions warning annotation.
import { spawnSync } from "node:child_process";

const MAX_WIDTH = 100;
const PATHS = ["src", "test", "README.md", ":(exclude)src/d1/migrations-sql.ts"];
// Lines longer than this are only counted as long; the pattern checks skip them.
const MAX_SCAN = 10_000;
const REVIEW_ID = /[Rr]eview (r[0-9]|row|list)|of the review|Probe P[0-9]|\bR[0-9]+-[LMN][0-9]+\b/;
// `it(`, `test(` or `describe(`, also with `.each(...)` whose arguments nest parentheses one
// level deep. The alternatives cannot overlap, so a failed match costs linear time.
const TEST_NAME = /\b(it|test|describe)(\.each\((?:[^()]|\([^()]*\))*\))?\(\s*["'`]/;
const ID_TEST_NAME = new RegExp(`${TEST_NAME.source}([A-Z]{1,2}[0-9]+[a-z]?|row [0-9]+)[:,]`);
const COMMENT = /^\s*(\/\/|\/\*|\*)/;
// Conventional Commits subject with a description that does not start with an upper-case letter.
// A revert subject that git generates is exempt.
const SUBJECT = /^([a-z]+(\([^()\s]+\))?!?: [^\sA-Z]|Revert ")/u;

const args = process.argv.slice(2);
// Raw output only on request or when neither GitHub Actions nor another CI is detected.
const rawOutput =
  args.includes("--raw") ||
  (process.env.GITHUB_ACTIONS === undefined && process.env.CI === undefined);

// A CI runner reads every output line for workflow commands, in more than one format. So in safe
// mode, the default, this script prints fixed text only: never git's stderr, a spawn error message
// or the base argument. The one untrusted value it prints is the file path in the `file=` property
// of a warning. Property escaping makes it safe: the runner parses a line that starts with "::" as
// that command first, and the escaping keeps the path inside its property. Each "##[" in the path
// is also broken up, as a defence if the runner changes its parsers. Raw output prints all of it
// unchanged, for local debugging.
/** @param {unknown} text */
const escapeProperty = (text) =>
  String(text)
    .replaceAll("%", "%25")
    .replaceAll("\r", "%0D")
    .replaceAll("\n", "%0A")
    .replaceAll(":", "%3A")
    .replaceAll(",", "%2C")
    .replaceAll("##[", "#%23[");

/**
 * Prints a finding on a commit: fixed text only, titled with the short sha.
 * @param {string} sha
 * @param {number} line
 * @param {string} message
 */
function warnCommit(sha, line, message) {
  if (!rawOutput) console.log(`::warning title=${escapeProperty(sha)}::line ${line}: ${message}`);
  else console.log(`${sha}:${line}: ${message}`);
}

/**
 * Prints one finding; `message` is fixed text from `findingsOf`.
 * @param {string} file
 * @param {number} line
 * @param {string} message
 */
function warn(file, line, message) {
  if (!rawOutput) console.log(`::warning file=${escapeProperty(file)},line=${line}::${message}`);
  else console.log(`${file}:${line}: ${message}`);
}

/**
 * Prints a note: fixed text as a warning annotation, or `local` in raw output.
 * @param {string} fixed
 * @param {string} [local]
 */
function note(fixed, local = fixed) {
  console.log(rawOutput ? local : `::warning::${fixed}`);
}

/**
 * Prints a log line: fixed text, or `local` in raw output.
 * @param {string} fixed
 * @param {string} [local]
 */
function log(fixed, local = fixed) {
  console.log(rawOutput ? local : fixed);
}

/** A Node error code or signal name, printed only when it has the expected shape. */
/** @param {unknown} value */
const codeName = (value) =>
  typeof value === "string" && /^[A-Z0-9_]+$/.test(value) ? value : "unknown";

/**
 * The findings of one added line.
 * @param {string} file
 * @param {string} text
 */
function findingsOf(file, text) {
  /** @type {string[]} */
  const found = [];
  const width = Array.from(text).length;
  const tableRow = file === "README.md" && text.trimStart().startsWith("|");
  if (width > MAX_WIDTH && !tableRow) found.push(`line is ${width} characters, over ${MAX_WIDTH}`);
  const code = (file.startsWith("src/") || file.startsWith("test/")) && width <= MAX_SCAN;
  if (code && (COMMENT.test(text) || TEST_NAME.test(text)) && REVIEW_ID.test(text)) {
    found.push("review id in a test name or comment; name the behaviour instead");
  } else if (code && ID_TEST_NAME.test(text)) {
    found.push("test name starts with an id; name the behaviour instead");
  }
  return found;
}

/**
 * The path of a `+++` header: `b/<path>`, or C-quoted as git writes unusual paths. Git adds a tab
 * after a path that contains a space.
 * @param {string} spec
 * @returns {string | null}
 */
function headerPath(spec) {
  if (spec.startsWith("/dev/null")) return null;
  if (!spec.startsWith('"')) return spec.replace(/\t$/, "").slice("b/".length);
  /** @type {number[]} */
  const bytes = [];
  for (let i = 1; i < spec.length && spec[i] !== '"'; i += 1) {
    const char = spec[i] ?? "";
    if (char !== "\\") {
      bytes.push(...Buffer.from(char, "utf8"));
      continue;
    }
    const octal = /^[0-7]{3}/.exec(spec.slice(i + 1));
    if (octal) {
      bytes.push(Number.parseInt(octal[0], 8));
      i += 3;
      continue;
    }
    const escaped = spec[i + 1] ?? "";
    /** @type {Record<string, string>} */
    const named = { n: "\n", t: "\t", a: "\x07", b: "\b", f: "\f", r: "\r", v: "\v" };
    bytes.push(...Buffer.from(named[escaped] ?? escaped, "utf8"));
    i += 1;
  }
  return Buffer.from(bytes).toString("utf8").slice("b/".length);
}

/**
 * Added lines of a zero-context diff, with their file and line number. The hunk header counts
 * say where a hunk ends, so an added line that starts with "++ " is never read as a file header.
 * @param {string} diff
 */
function addedLines(diff) {
  /** @type {{ file: string, line: number, text: string }[]} */
  const lines = [];
  /** @type {string | null} */
  let file = null;
  let next = 0;
  let oldLeft = 0;
  let newLeft = 0;
  for (const raw of diff.split("\n")) {
    if (oldLeft > 0 || newLeft > 0) {
      if (raw.startsWith("+")) {
        if (file !== null) lines.push({ file, line: next, text: raw.slice(1) });
        next += 1;
        newLeft -= 1;
      } else if (raw.startsWith("-")) {
        oldLeft -= 1;
      }
      continue;
    }
    if (raw.startsWith("+++ ")) {
      file = headerPath(raw.slice("+++ ".length));
    } else if (raw.startsWith("@@")) {
      const match = /^@@ -\d+(?:,(\d+))? \+(\d+)(?:,(\d+))? @@/.exec(raw);
      if (!match) continue;
      oldLeft = match[1] === undefined ? 1 : Number(match[1]);
      next = Number(match[2]);
      newLeft = match[3] === undefined ? 1 : Number(match[3]);
    }
  }
  return lines;
}

/**
 * The findings of one commit message, as `{ line, message }` with 1-based line numbers.
 * @param {string} message
 */
function messageFindings(message) {
  /** @type {{ line: number, message: string }[]} */
  const found = [];
  const lines = message.replace(/\n+$/, "").split("\n");
  lines.forEach((text, index) => {
    const width = Array.from(text).length;
    if (width > MAX_WIDTH) {
      found.push({ line: index + 1, message: `${width} characters, over ${MAX_WIDTH}` });
    }
  });
  if (!SUBJECT.test(lines[0] ?? "")) {
    found.push({ line: 1, message: "subject is not `type(scope): lowercase description`" });
  }
  return found;
}

/**
 * Runs git and returns its stdout. On a failure it prints a note and returns null: warn mode
 * reports a missing base, it never fails the build. `what` is fixed text; `local` names the
 * range for raw output.
 * @param {string[]} gitArgs
 * @param {string} what
 * @param {string} local
 * @returns {string | null}
 */
function runGit(gitArgs, what, local) {
  const git = spawnSync("git", ["-c", "core.quotePath=false", ...gitArgs], {
    encoding: "utf8",
    maxBuffer: 64 * 1024 * 1024,
    stdio: ["ignore", "pipe", "pipe"],
  });
  const stderr = (git.stderr ?? "").trimEnd();
  if (git.error) {
    note(
      `${what} skipped: spawn failed: ${codeName(/** @type {NodeJS.ErrnoException} */ (git.error).code)}`,
      `${what} skipped: git ${local} failed: ${git.error.message}`,
    );
    return null;
  }
  if (git.status !== 0) {
    const exit = git.status === null ? codeName(git.signal) : String(git.status);
    note(`${what} skipped: git exited ${exit}`, `${what} skipped: git ${local} failed\n${stderr}`);
    return null;
  }
  // Git warnings, for example about line endings, name paths that come from the change.
  if (stderr) log("git produced warnings (not shown)", stderr);
  return git.stdout;
}

/**
 * Warns about the messages of the commits in base..head; returns the number of findings.
 * @param {string} base
 * @param {string} head
 */
function checkCommits(base, head) {
  // `-z` ends each commit with NUL, and %x00 splits the short sha from the body: no message
  // text can break the parsing.
  const out = runGit(
    ["log", "-z", "--no-merges", "--format=%h%x00%B", `${base}..${head}`, "--"],
    "commit message warnings",
    `log ${base}..${head}`,
  );
  if (out === null) return 0;
  const fields = out.split("\0");
  let count = 0;
  for (let i = 0; i + 1 < fields.length; i += 2) {
    const sha = (fields[i] ?? "").replace(/^\n/, "");
    if (!/^[0-9a-f]+$/.test(sha)) continue;
    for (const { line, message } of messageFindings(fields[i + 1] ?? "")) {
      warnCommit(sha, line, message);
      count += 1;
    }
  }
  return count;
}

function main() {
  const [base = "origin/main", head = "HEAD"] = args.filter((arg) => arg !== "--raw");
  if (base.startsWith("-") || head.startsWith("-")) {
    const message = "style warnings skipped: the base looks like an option";
    note(message, `${message}: ${base} ${head}`);
    return;
  }
  const diff = runGit(
    [
      "diff",
      "-U0",
      "--no-color",
      "--no-ext-diff",
      "--src-prefix=a/",
      "--dst-prefix=b/",
      base,
      "--",
      ...PATHS,
    ],
    "style warnings",
    `diff against ${base}`,
  );
  let count = 0;
  if (diff !== null) {
    for (const { file, line, text } of addedLines(diff)) {
      for (const message of findingsOf(file, text)) {
        warn(file, line, message);
        count += 1;
      }
    }
  }
  count += checkCommits(base, head);
  const summary = `style warnings: ${count} on lines and commit messages added since`;
  log(`${summary} the base`, `${summary} ${base}`);
}

main();
