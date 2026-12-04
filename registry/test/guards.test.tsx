import { readFileSync } from "node:fs";
import { join, relative } from "node:path";
import { describe, expect, it } from "vitest";
import { de } from "@/lib/identkit/messages/de";
import { en } from "@/lib/identkit/messages/en";
import type { IdentkitMessages } from "@/lib/identkit/messages";
import {
  DARK_PROBES,
  DARK_STYLE,
  EM_DASH,
  ENUMERATION,
  ENUMERATION_PROBES,
  files,
  texts,
} from "./rules";

const SRC = join(import.meta.dirname, "..", "src");

const flags = (text: string) => ENUMERATION.some((rule) => rule.test(text));

describe("guard rules", () => {
  it.each(ENUMERATION_PROBES.flagged)("flags the account wording %j", (text) => {
    expect(flags(text)).toBe(true);
  });

  it.each(ENUMERATION_PROBES.allowed)("allows the wording %j", (text) => {
    expect(flags(text)).toBe(false);
  });

  it.each(DARK_PROBES)("flags the dark style %j", (style) => {
    expect(DARK_STYLE.test(style)).toBe(true);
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
    expect(source).toMatch(/onClick=\{\(\) => void confirm\(\)\}/);
  });
});
