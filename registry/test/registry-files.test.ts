import { existsSync, readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";

// `registry.json` at the repo root is the source of truth. The built items in `registry/r` are
// committed, because `shadcn add <url>` needs the file content inside the item JSON. If a build
// is stale, a consumer who installs from a tag gets old code.

const REGISTRY = join(import.meta.dirname, "..");
const ROOT = join(REGISTRY, "..");

interface SourceItem {
  name: string;
  files: { path: string; target: string }[];
}

interface BuiltItem {
  files: { path: string; target: string; content: string }[];
}

const source = JSON.parse(readFileSync(join(ROOT, "registry.json"), "utf8")) as {
  items: SourceItem[];
};

const rows = source.items.flatMap((item) =>
  item.files.map((file) => [item.name, file.path, file.target] as const),
);

describe("registry.json", () => {
  it("lists the items", () => {
    expect(source.items.length).toBeGreaterThan(0);
  });

  it.each(rows)("%s: %s exists", (_, path) => {
    expect(existsSync(join(ROOT, path))).toBe(true);
  });
});

describe("built items", () => {
  it("holds one file per item, plus registry.json, and no orphan", () => {
    const expected = [...source.items.map((item) => `${item.name}.json`), "registry.json"];
    expect(readdirSync(join(REGISTRY, "r")).sort()).toEqual(expected.sort());
  });

  it.each(source.items.map((item) => [item.name] as const))(
    "%s is built and matches its sources",
    (name) => {
      const built = JSON.parse(
        readFileSync(join(REGISTRY, "r", `${name}.json`), "utf8"),
      ) as BuiltItem;
      const item = source.items.find((entry) => entry.name === name)!;
      expect(built.files.map((file) => file.path)).toEqual(item.files.map((file) => file.path));
      for (const file of built.files) {
        expect(file.content).toBe(readFileSync(join(ROOT, file.path), "utf8"));
      }
    },
  );
});
