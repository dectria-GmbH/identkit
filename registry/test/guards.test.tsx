import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative } from "node:path";
import { describe, expect, it } from "vitest";
import { de } from "@/lib/identkit/messages/de";
import { en } from "@/lib/identkit/messages/en";
import type { IdentkitMessages } from "@/lib/identkit/messages";

// Rules that hold for every file a consumer copies. Each could become a lint rule.

const SRC = join(import.meta.dirname, "..", "src");

function files(dir: string): string[] {
  return readdirSync(dir).flatMap((name) => {
    const path = join(dir, name);
    return statSync(path).isDirectory() ? files(path) : [path];
  });
}

function texts(messages: IdentkitMessages): string[] {
  return Object.values(messages).flatMap((section: Record<string, string>) =>
    Object.values(section),
  );
}

/** Wording that tells whether an account exists for an address. */
const ENUMERATION = [
  /no account/i,
  /account (?:does not|doesn't) exist/i,
  /not registered/i,
  /unknown (?:e-?mail|address|user)/i,
  /user not found/i,
  /kein(?:e|en)? (?:konto|account|benutzer)/i,
  /nicht registriert/i,
  /unbekannte (?:e-?mail|adresse)/i,
  /existiert nicht/i,
];

describe("source guards", () => {
  it("ships light mode only: no dark: variants and no prefers-color-scheme", () => {
    const found = files(SRC).flatMap((path) => {
      const source = readFileSync(path, "utf8");
      return /(?<![\w-])dark:|prefers-color-scheme/.test(source) ? [relative(SRC, path)] : [];
    });
    expect(found).toEqual([]);
  });

  it("uses no em dash in code or texts", () => {
    const emDash = String.fromCharCode(0x2014);
    const found = files(SRC).filter((path) => readFileSync(path, "utf8").includes(emDash));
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
    const calls = source.match(/\bconfirm\(\)/g) ?? [];
    expect(calls).toHaveLength(1);
    expect(source).toMatch(/onClick=\{\(\) => void confirm\(\)\}/);
  });
});
