import { readFileSync } from "node:fs";
import { join, relative } from "node:path";
import { describe, expect, it } from "vitest";
import de from "../messages/de.json";
import en from "../messages/en.json";
import {
  DARK_STYLE,
  EM_DASH,
  ENUMERATION,
  files,
  oneSidedBorders,
  texts,
} from "../../../registry/test/rules";

// The registry rules, applied to the app's own files: pages, demos, primitives, styles and
// the app texts.

const APP = join(import.meta.dirname, "..");
const SOURCES = ["app", "components", "lib", "i18n", "messages", "proxy.ts"].flatMap((entry) => {
  const path = join(APP, entry);
  return entry.includes(".") ? [path] : files(path);
});

describe("app guards", () => {
  it("finds the app's files", () => {
    expect(SOURCES.map((path) => relative(APP, path))).toEqual(
      expect.arrayContaining(["app/globals.css", "components/ui/button.tsx", "messages/de.json"]),
    );
    expect(texts(de)).toContain(de.link.requestNew);
    expect(texts(en).length).toBeGreaterThan(20);
  });

  it("ships light mode only", () => {
    const found = SOURCES.filter((path) => DARK_STYLE.test(readFileSync(path, "utf8")));
    expect(found.map((path) => relative(APP, path))).toEqual([]);
  });

  it("uses no em dash", () => {
    const found = SOURCES.filter((path) => readFileSync(path, "utf8").includes(EM_DASH));
    expect(found.map((path) => relative(APP, path))).toEqual([]);
  });

  it.each([
    ["en", en],
    ["de", de],
  ] as const)("has no %s app text that says whether an account exists", (_, messages) => {
    const found = texts(messages).filter((text) => ENUMERATION.some((rule) => rule.test(text)));
    expect(found).toEqual([]);
  });

  // Warn mode, as in the registry: it reports and fails nothing yet.
  it("warns on rounded elements with a border on one side only", async ({ annotate }) => {
    for (const path of SOURCES) {
      for (const classes of oneSidedBorders(readFileSync(path, "utf8"))) {
        const message = `[guard warning] one-sided border: ${relative(APP, path)}: ${classes}`;
        console.warn(message);
        await annotate(message, "warning");
      }
    }
  });

  it("keeps the same keys and placeholders in de and en", () => {
    const entries = (messages: unknown, prefix = ""): string[] =>
      typeof messages === "string"
        ? [`${prefix} ${(messages.match(/\{\w+\}/g) ?? []).sort().join(",")}`]
        : Object.entries(messages as Record<string, unknown>).flatMap(([key, value]) =>
            entries(value, prefix ? `${prefix}.${key}` : key),
          );
    expect(entries(de).sort()).toEqual(entries(en).sort());
  });
});
