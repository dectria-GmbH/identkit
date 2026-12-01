// Warns about added lines that break two style rules, in warn mode: it always exits 0.
// - a line over 100 characters in src/, test/ or README.md (README table rows and the generated
//   src/d1/migrations-sql.ts excluded);
// - a review id in a test name or a comment in src/ or test/ ("review r2", "of the review",
//   "Probe P1", "R3-N1", or a test name that starts with an id such as "M1:" or "row 4:").
//
// Usage: node scripts/warn-style.mjs [base]. It compares `base` (default origin/main) with the
// working tree. In GitHub Actions each finding is a warning annotation on its line.
import { execFileSync } from "node:child_process";

const MAX_WIDTH = 100;
const PATHS = ["src", "test", "README.md", ":(exclude)src/d1/migrations-sql.ts"];
const REVIEW_ID = /[Rr]eview (r[0-9]|row|list)|of the review|Probe P[0-9]|\bR[0-9]+-[LMN][0-9]+\b/;
const ID_TEST_NAME =
  /\b(it|test|describe)(\.each\(.*\))?\(\s*["'`]([A-Z]{1,2}[0-9]+[a-z]?|row [0-9]+)[:,]/;
const COMMENT = /^\s*(\/\/|\/\*|\*)/;
const TEST_NAME = /\b(it|test|describe)(\.each\(.*\))?\(\s*["'`]/;

const inActions = process.env.GITHUB_ACTIONS === "true";

/** Prints one finding: an annotation in GitHub Actions, a plain line elsewhere. */
function warn(file, line, message) {
  if (inActions) console.log(`::warning file=${file},line=${line}::${message}`);
  else console.log(`${file}:${line}: ${message}`);
}

/** The findings of one added line. */
function findingsOf(file, text) {
  const found = [];
  const width = [...text].length;
  const tableRow = file === "README.md" && text.trimStart().startsWith("|");
  if (width > MAX_WIDTH && !tableRow) found.push(`line is ${width} characters, over ${MAX_WIDTH}`);
  const code = file.startsWith("src/") || file.startsWith("test/");
  if (code && (COMMENT.test(text) || TEST_NAME.test(text)) && REVIEW_ID.test(text)) {
    found.push("review id in a test name or comment; name the behaviour instead");
  } else if (code && ID_TEST_NAME.test(text)) {
    found.push("test name starts with an id; name the behaviour instead");
  }
  return found;
}

/** Added lines of a zero-context diff, with their file and line number. */
function addedLines(diff) {
  const lines = [];
  let file = null;
  let next = 0;
  for (const raw of diff.split("\n")) {
    if (raw.startsWith("+++ ")) {
      file = raw === "+++ /dev/null" ? null : raw.slice("+++ b/".length);
    } else if (raw.startsWith("@@")) {
      const match = /\+(\d+)/.exec(raw);
      next = match ? Number(match[1]) : 0;
    } else if (raw.startsWith("+") && file !== null) {
      lines.push({ file, line: next, text: raw.slice(1) });
      next += 1;
    }
  }
  return lines;
}

function main() {
  const base = process.argv[2] ?? "origin/main";
  let diff;
  try {
    diff = execFileSync(
      "git",
      ["diff", "-U0", "--no-color", "--no-ext-diff", base, "--", ...PATHS],
      { encoding: "utf8", maxBuffer: 64 * 1024 * 1024 },
    );
  } catch (error) {
    // Warn mode: a missing base is reported, never a failed build.
    const message = `style warnings skipped: git diff against ${base} failed`;
    console.log(inActions ? `::warning::${message}` : message);
    console.log(String(error instanceof Error ? error.message : error));
    return;
  }
  let count = 0;
  for (const { file, line, text } of addedLines(diff)) {
    for (const message of findingsOf(file, text)) {
      warn(file, line, message);
      count += 1;
    }
  }
  console.log(`style warnings: ${count} on lines added since ${base}`);
}

main();
