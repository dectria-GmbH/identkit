import { readFileSync } from "node:fs";
import { join, relative } from "node:path";
import { describe, expect, it } from "vitest";
import { de } from "@/lib/identkit/messages/de";
import { en } from "@/lib/identkit/messages/en";
import type { IdentkitMessages } from "@/lib/identkit/messages";
import {
  BORDER_PROBES,
  DARK_PROBES,
  DARK_STYLE,
  EM_DASH,
  ENUMERATION,
  ENUMERATION_PROBES,
  files,
  oneSidedBorders,
  texts,
} from "./rules";

const SRC = join(import.meta.dirname, "..", "src");

const flags = (text: string) => ENUMERATION.some((rule) => rule.test(text));

describe("guard rules", () => {
  it("has one probe per account wording rule", () => {
    expect(ENUMERATION_PROBES.flagged).toHaveLength(ENUMERATION.length);
  });

  it.each(ENUMERATION.map((rule, index) => [index, rule, ENUMERATION_PROBES.flagged[index]!]))(
    "rule %i (%s) flags its probe %j",
    (_, rule, probe) => {
      expect(rule.test(probe)).toBe(true);
    },
  );

  it.each(ENUMERATION_PROBES.allowed)("allows the wording %j", (text) => {
    expect(flags(text)).toBe(false);
  });

  it.each(DARK_PROBES)("flags the dark style %j", (style) => {
    expect(DARK_STYLE.test(style)).toBe(true);
  });

  it.each(BORDER_PROBES.flagged)("flags the one-sided border %s", (classes) => {
    expect(oneSidedBorders(classes)).toEqual([classes]);
  });

  it.each(BORDER_PROBES.allowed)("allows the classes %s", (classes) => {
    expect(oneSidedBorders(classes)).toEqual([]);
  });

  it("reads the files and texts it checks", () => {
    expect(files(SRC).map((path) => relative(SRC, path))).toEqual(
      expect.arrayContaining([
        "components/identkit/link-sign-in.tsx",
        "lib/identkit/messages/de.ts",
      ]),
    );
    expect(texts(en)).toContain(en.link.invalid);
    expect(texts(de)).toHaveLength(texts(en).length);
  });
});

describe("source guards", () => {
  it("ships light mode only: no dark: variants and no prefers-color-scheme", () => {
    const found = files(SRC).flatMap((path) => {
      const source = readFileSync(path, "utf8");
      return DARK_STYLE.test(source) ? [relative(SRC, path)] : [];
    });
    expect(found).toEqual([]);
  });

  it("uses no em dash in code or texts", () => {
    const found = files(SRC).filter((path) => readFileSync(path, "utf8").includes(EM_DASH));
    expect(found.map((path) => relative(SRC, path))).toEqual([]);
  });

  it.each([
    ["en", en],
    ["de", de],
  ] as const)("has no %s text that says whether an account exists", (_, messages) => {
    const found = texts(messages).filter((text) => ENUMERATION.some((rule) => rule.test(text)));
    expect(found).toEqual([]);
  });

  // Warn mode: the check reports rounded elements with a border on one side, and fails nothing
  // yet. In CI each finding is a warning annotation on the run. It can block once it ran two
  // weeks without false hits.
  it("warns on rounded elements with a border on one side only", async ({ annotate }) => {
    for (const path of files(SRC)) {
      for (const classes of oneSidedBorders(readFileSync(path, "utf8"))) {
        const message = `[guard warning] one-sided border: ${relative(SRC, path)}: ${classes}`;
        console.warn(message);
        await annotate(message, "warning");
      }
    }
  });

  it("keeps the same keys and placeholders in de and en", () => {
    for (const [section, values] of Object.entries(en)) {
      const other = de[section as keyof IdentkitMessages] as Record<string, string>;
      expect(Object.keys(other).sort()).toEqual(Object.keys(values).sort());
      for (const [key, text] of Object.entries(values as Record<string, string>)) {
        const holes = (value: string) => (value.match(/\{\w+\}/g) ?? []).sort();
        expect(holes(other[key]!), `${section}.${key}`).toEqual(holes(text));
      }
    }
  });

  it("never redeems a link outside a click handler", () => {
    const source = readFileSync(join(SRC, "components/identkit/link-sign-in.tsx"), "utf8");
    // `confirm` appears twice: where the hook result is destructured, and in the click handler.
    // A third use, such as `onFocus={confirm}`, could redeem without a click.
    const uses = source.match(/(?<![.\w])confirm\b/g) ?? [];
    expect(uses).toHaveLength(2);
    expect(source).toMatch(/\{[^}]*\bconfirm\b[^}]*\} = useLinkSignIn\(/);
    expect(source).toMatch(/onClick=\{\(\) => \{\s*if \(!redeeming\) void confirm\(\);\s*\}\}/);
  });
});
