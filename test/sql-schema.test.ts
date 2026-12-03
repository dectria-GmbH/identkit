import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { MIGRATIONS_DIR, splitStatements } from "../src/postgres/index.js";

const POSTGRES_SRC = fileURLToPath(new URL("../src/postgres/", import.meta.url));

/** The PostgreSQL migrations, comments dropped, by file name. */
const migrations = readdirSync(MIGRATIONS_DIR)
  .filter((name) => name.endsWith(".sql"))
  .map((name) => ({
    name,
    text: splitStatements(readFileSync(join(MIGRATIONS_DIR, name), "utf8")).join(";\n"),
  }));

/** The PostgreSQL store and migration runner, as written. */
const sources = readdirSync(POSTGRES_SRC)
  .filter((name) => name.endsWith(".ts"))
  .map((name) => ({ name, text: readFileSync(join(POSTGRES_SRC, name), "utf8") }));

/**
 * A schema in front of an identkit table (`public.identkit_accounts`, `"app"."identkit_x"`), a
 * `public.` prefix on anything, or Kysely's `withSchema`.
 */
const SCHEMA_QUALIFIED = /\b\w+"?\s*\.\s*"?identkit_|\bpublic\s*\.|\.withSchema\(/i;

/** Statements that need more than the CREATE and USAGE privileges on the schema. */
const PRIVILEGED = new RegExp(
  String.raw`\b(GRANT|REVOKE|SECURITY\s+DEFINER` +
    String.raw`|CREATE\s+(EXTENSION|SCHEMA|ROLE|USER|DATABASE)` +
    String.raw`|ALTER\s+(ROLE|USER|DATABASE|SYSTEM|DEFAULT\s+PRIVILEGES)` +
    String.raw`|SET\s+(ROLE|SESSION\s+AUTHORIZATION|search_path))\b`,
  "i",
);

const offending = (files: { name: string; text: string }[], pattern: RegExp) =>
  files.flatMap(({ name, text }) =>
    text
      .split("\n")
      .filter((line) => pattern.test(line))
      .map((line) => `${name}: ${line.trim()}`),
  );

describe("PostgreSQL schema", () => {
  it("rule: no statement names a schema, so every table lands in the search_path schema", () => {
    // Control: the scan reads the files and finds the unqualified names.
    expect(migrations.length).toBeGreaterThanOrEqual(12);
    expect(sources.map((s) => s.name)).toEqual(expect.arrayContaining(["store.ts", "migrate.ts"]));
    expect(migrations.some((m) => /CREATE TABLE identkit_accounts\b/.test(m.text))).toBe(true);
    expect(offending([...migrations, ...sources], SCHEMA_QUALIFIED)).toEqual([]);
  });

  it("rule: the migrations need no privilege beyond CREATE and USAGE on the schema", () => {
    expect(offending(migrations, PRIVILEGED)).toEqual([]);
  });

  it("the patterns match what they must refuse", () => {
    for (const line of [
      "CREATE TABLE public.identkit_accounts (",
      'SELECT * FROM "app"."identkit_sessions"',
      '.selectFrom("auth.identkit_otp_flows")',
      'db.withSchema("auth")',
    ]) {
      expect(SCHEMA_QUALIFIED.test(line), line).toBe(true);
    }
    for (const line of ["grant_id text NOT NULL", 'eb.ref("c.last_used_at")', "identkit_x.id"]) {
      expect(SCHEMA_QUALIFIED.test(line) || PRIVILEGED.test(line), line).toBe(false);
    }
    for (const line of [
      "GRANT SELECT ON identkit_accounts TO app",
      "CREATE EXTENSION pgcrypto",
      "CREATE SCHEMA identkit",
      "CREATE ROLE app",
      "LANGUAGE sql SECURITY DEFINER",
      "SET search_path = identkit",
    ]) {
      expect(PRIVILEGED.test(line), line).toBe(true);
    }
  });
});
