/**
 * PostgreSQL tests. They run only when DATABASE_URL points to a throwaway database:
 *
 *   DATABASE_URL=postgres://user:pass@localhost:5432/scratch pnpm test:postgres
 *
 * Each run creates its own schema and drops it at the end.
 */
import { randomBytes } from "node:crypto";
import { copyFile, mkdtemp, readdir, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Kysely, PostgresDialect, sql } from "kysely";
import pg from "pg";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import {
  createPostgresStore,
  migrateIdentkit,
  MIGRATIONS_DIR,
  splitStatements,
  type IdentkitDatabase,
} from "../../src/postgres/index.js";
import { MIGRATION_LOCK_KEY } from "../../src/postgres/migrate.js";
import type {
  IdentkitStore,
  OAuthAccessTokenRecord,
  OAuthClientRecord,
  OAuthGrantRecord,
  OidcLinkRecord,
} from "../../src/storage/types.js";
import { setup } from "../helpers.js";
import { deviceRow } from "../device-helpers.js";
import { runStoreContract } from "../store-contract.js";
import { runStoreFlows } from "../store-flows.js";
import { oauthRowsAfterAccountDelete } from "../oauth-helpers.js";

const url = process.env["DATABASE_URL"];
const schema = `identkit_test_${randomBytes(6).toString("hex")}`;

let db: Kysely<IdentkitDatabase> | undefined;
let store: IdentkitStore | undefined;

function requireStore(): IdentkitStore {
  if (!store) throw new Error("store not initialised");
  return store;
}

const DAY_MS = 86_400_000;

function oauthStore() {
  const oauth = requireStore().oauth;
  if (!oauth) throw new Error("store has no oauth");
  return oauth;
}

const tag = () => randomBytes(6).toString("hex");

/** A Kysely instance whose sessions default to REPEATABLE READ, as a role setting can do. */
function repeatableReadDb(): Kysely<IdentkitDatabase> {
  if (!url) throw new Error("no DATABASE_URL");
  const pool = new pg.Pool({ connectionString: url, max: 4, options: `-c search_path=${schema}` });
  pool.on("connect", (client) => {
    void client.query("SET default_transaction_isolation = 'repeatable read'");
  });
  return new Kysely<IdentkitDatabase>({ dialect: new PostgresDialect({ pool }) });
}

/**
 * Holds the lock of one expired challenge row, starts `first`, then the other call once `first`
 * waits for the lock, and releases when both wait. Both take their snapshot before either
 * deletes. `first` holds the tuple lock and waits on the holder's transaction; the other waits on
 * the tuple lock, so `first` deletes the row. Each order catches one regression: purge first
 * fails on a consume that throws on a lost race, consume first on a purge outside READ COMMITTED.
 */
async function challengeRace(first: "purge" | "consume") {
  const rr = repeatableReadDb();
  let holder: pg.Client | undefined;
  let probe: pg.Client | undefined;
  try {
    holder = await connection();
    probe = await connection();
    const shown = await sql<{
      default_transaction_isolation: string;
    }>`SHOW default_transaction_isolation`.execute(rr);
    expect(shown.rows[0]?.default_transaction_isolation).toBe("repeatable read");
    const challenges = createPostgresStore(rr).challenges;
    const purge = challenges.purge?.bind(challenges);
    if (!purge) throw new Error("store has no challenges.purge");
    // Older than every other case's rows, so the purge below counts only this one.
    const expiresAt = new Date("2000-01-01T00:00:00.000Z");
    const digest = `pg-rr-chal-${tag()}`;
    await challenges.insert({
      id: `pg-rr-cid-${tag()}`,
      challengeDigest: digest,
      purpose: "sign_in",
      accountId: null,
      sessionId: null,
      enrollmentTokenDigest: null,
      payloadHash: null,
      nonce: null,
      createdAt: expiresAt,
      expiresAt,
    });
    const calls = {
      purge: () => settle(purge({ before: new Date(expiresAt.getTime() + 1000), limit: 10 })),
      consume: () => settle(challenges.consumeByDigest(digest, "sign_in")),
    };

    await holder.query("BEGIN");
    await holder.query(
      "SELECT id FROM identkit_challenges WHERE challenge_digest = $1 FOR UPDATE",
      [digest],
    );
    const holderPid = await backendPid(holder);
    const purgeFirst = first === "purge" ? calls.purge() : null;
    const consumeFirst = first === "consume" ? calls.consume() : null;
    const firstPid = await blockedBy(probe, [holderPid]);
    const purging = purgeFirst ?? calls.purge();
    const consuming = consumeFirst ?? calls.consume();
    await blockedBy(probe, [holderPid, firstPid], [firstPid]);
    await holder.query("COMMIT");

    const purged = await purging;
    const consumed = await consuming;
    if (!("value" in purged)) throw purged.error;
    if (!("value" in consumed)) throw consumed.error;
    if (first === "purge") {
      expect(purged.value).toBe(1);
      expect(consumed.value).toBeNull();
    } else {
      expect(purged.value).toBe(0);
      expect(consumed.value).toMatchObject({ challengeDigest: digest });
    }
    expect(await challenges.consumeByDigest(digest, "sign_in")).toBeNull();
  } finally {
    await holder?.query("ROLLBACK").catch(() => undefined);
    await holder?.end();
    await probe?.end();
    await rr.destroy();
  }
}

/**
 * Holds the row lock of one account, starts `first` and `second` one after the other on a store
 * whose sessions default to REPEATABLE READ, and releases when both wait. Both take their first
 * snapshot before either writes, so a method outside READ COMMITTED misses the other's rows.
 */
async function accountLockRace(
  accountId: string,
  first: (store: IdentkitStore) => Promise<unknown>,
  second: (store: IdentkitStore) => Promise<unknown>,
) {
  const rr = repeatableReadDb();
  let holder: pg.Client | undefined;
  let probe: pg.Client | undefined;
  try {
    holder = await connection();
    probe = await connection();
    const shown = await sql<{
      default_transaction_isolation: string;
    }>`SHOW default_transaction_isolation`.execute(rr);
    expect(shown.rows[0]?.default_transaction_isolation).toBe("repeatable read");
    const rrStore = createPostgresStore(rr);
    await holder.query("BEGIN");
    await holder.query("SELECT id FROM identkit_accounts WHERE id = $1 FOR UPDATE", [accountId]);
    const holderPid = await backendPid(holder);
    const firstCall = settle(first(rrStore));
    const firstPid = await blockedBy(probe, [holderPid]);
    const secondCall = settle(second(rrStore));
    await blockedBy(probe, [holderPid, firstPid], [firstPid]);
    await holder.query("COMMIT");
    for (const result of [await firstCall, await secondCall]) {
      if (!("value" in result)) throw result.error;
    }
  } finally {
    await holder?.query("ROLLBACK").catch(() => undefined);
    await holder?.end();
    await probe?.end();
    await rr.destroy();
  }
}

async function newAccount(name: string): Promise<string> {
  const t = setup({ store: requireStore() });
  const created = await t.ik.accounts.create({ email: `pg-rr-${name}-${tag()}@example.org` });
  if (created.status !== "created") throw new Error("not created");
  return created.account.id;
}

/** The enrollment tokens of one account that are not revoked. */
async function openTokens(accountId: string): Promise<number> {
  if (!db) throw new Error("database not initialised");
  const rows = await db
    .selectFrom("identkit_enrollment_tokens")
    .select("token_digest")
    .where("account_id", "=", accountId)
    .where("revoked_at", "is", null)
    .execute();
  return rows.length;
}

/** A connection outside the store's pool, with explicit BEGIN and COMMIT. */
async function connection(): Promise<pg.Client> {
  if (!url) throw new Error("no DATABASE_URL");
  const client = new pg.Client({ connectionString: url, options: `-c search_path=${schema}` });
  await client.connect();
  return client;
}

async function backendPid(client: pg.Client): Promise<number> {
  const { rows } = await client.query<{ pid: number }>("SELECT pg_backend_pid() AS pid");
  const pid = rows[0]?.pid;
  if (pid === undefined) throw new Error("no backend pid");
  return pid;
}

/**
 * Waits until a backend other than those in `except` waits on a lock that one of `by` holds,
 * and returns its pid. Polls pg_blocking_pids, so the test goes on only once the other call is
 * really blocked, not after a guessed sleep.
 */
async function blockedBy(probe: pg.Client, by: number[], except: number[] = []): Promise<number> {
  const deadline = Date.now() + 10_000;
  for (;;) {
    const { rows } = await probe.query<{ pid: number }>(
      "SELECT pid FROM pg_stat_activity WHERE pg_blocking_pids(pid) && $1::int[]",
      [by],
    );
    const found = rows.map((r) => r.pid).find((pid) => !except.includes(pid) && !by.includes(pid));
    if (found !== undefined) return found;
    if (Date.now() > deadline) throw new Error("no call waited on the lock");
    await new Promise((resolve) => setTimeout(resolve, 20));
  }
}

/** Settles a promise into its value or its error, so a test can await it after other steps. */
function settle<T>(promise: Promise<T>): Promise<{ value: T } | { error: unknown }> {
  return promise.then(
    (value) => ({ value }),
    (error: unknown) => ({ error }),
  );
}

async function lockAccount(id: string) {
  const inserted = await requireStore().accounts.insert({
    id,
    email: `${id}@example.org`,
    webauthnUserId: `wu-${id}`,
    status: "active",
    createdAt: new Date(),
    personKeyDigest: null,
    assuranceLevel: null,
    identityVerifiedAt: null,
  });
  if (inserted !== "inserted") throw new Error(inserted);
  return id;
}

function lockClient(id: string, overrides: Partial<OAuthClientRecord> = {}): OAuthClientRecord {
  return {
    id,
    secretDigest: null,
    secretDigestAlgorithm: null,
    authMethod: "none",
    grantTypes: ["authorization_code", "refresh_token"],
    redirectUris: ["http://127.0.0.1/cb"],
    name: null,
    source: "dynamic",
    createdAt: new Date(Date.now() - 400 * DAY_MS),
    lastUsedAt: new Date(Date.now() - 300 * DAY_MS),
    ...overrides,
  };
}

function lockGrant(accountId: string, clientId: string): OAuthGrantRecord {
  const now = Date.now();
  return {
    id: `grant-${tag()}`,
    accountId,
    clientId,
    scopes: ["mcp:read"],
    resource: "https://example.com/mcp",
    createdAt: new Date(now),
    expiresAt: new Date(now + 90 * DAY_MS),
    generation: 1,
    refreshRefDigest: `ref-${tag()}`,
    refreshDigest: `refresh-${tag()}`,
    refreshDigestAlgorithm: "hmac-sha256",
    previousRefreshDigest: null,
    refreshedAt: null,
    refreshExpiresAt: new Date(now + 30 * DAY_MS),
    codeDigest: null,
    source: "created",
  };
}

function lockToken(grantId: string, digest = `access-${tag()}`): OAuthAccessTokenRecord {
  const now = Date.now();
  return {
    digest,
    grantId,
    generation: 1,
    scopes: ["mcp:read"],
    createdAt: new Date(now),
    expiresAt: new Date(now + 3_600_000),
  };
}

/** Three idle clients in id order; the first holds a live grant. Inserted in reverse. */
async function threeIdleClients() {
  const oauth = oauthStore();
  const prefix = `lockorder-${tag()}`;
  const [busy, first, second] = [0, 1, 2].map((n) => lockClient(`${prefix}-${n}`));
  if (!busy || !first || !second) throw new Error("no clients");
  for (const c of [second, first, busy]) await oauth.insertClient(c);
  const accountId = await lockAccount(`acc-${tag()}`);
  const live = lockGrant(accountId, busy.id);
  await oauth.insertGrant(live, lockToken(live.id), { maxOtherGrants: 10, at: new Date() });
  return { oauth, busy, first, second };
}

/** Purge bounds that make the clients of `lockClient` idle, and no client of the 2030 cases. */
function purgeBounds() {
  const at = new Date();
  return {
    at,
    unusedBefore: new Date(at.getTime() - 30 * DAY_MS),
    idleBefore: new Date(at.getTime() - 180 * DAY_MS),
    windowBefore: new Date(at.getTime() - DAY_MS),
  };
}

/** The ids of these clients in their physical order on disk. */
async function heapOrder(probe: pg.Client, ids: string[]): Promise<string[]> {
  const { rows } = await probe.query<{ id: string }>(
    "SELECT id FROM identkit_oauth_clients WHERE id = ANY($1) ORDER BY ctid",
    [ids],
  );
  return rows.map((r) => r.id);
}

/** The clients that a purge with these bounds selects, by the purge rule, in id order. */
async function purgeCandidates(
  probe: pg.Client,
  b: { at: Date; unusedBefore: Date; idleBefore: Date },
): Promise<string[]> {
  const { rows } = await probe.query<{ id: string }>(
    `SELECT c.id FROM identkit_oauth_clients c
     WHERE ((c.last_used_at IS NULL AND c.created_at < $1) OR c.last_used_at < $2)
       AND NOT EXISTS (SELECT 1 FROM identkit_oauth_grants g
                       WHERE g.client_id = c.id AND g.expires_at > $3)
       AND NOT EXISTS (SELECT 1 FROM identkit_oauth_codes o
                       WHERE o.client_id = c.id AND o.expires_at > $3)
     ORDER BY c.id`,
    [b.unusedBefore, b.idleBefore, b.at],
  );
  return rows.map((r) => r.id);
}

/**
 * A second store on its own pool whose sessions use the planner settings, for example to force
 * a scan order. The caller destroys the returned database.
 */
function plannedStore(settings: string) {
  if (!url) throw new Error("no DATABASE_URL");
  const planned = new Kysely<IdentkitDatabase>({
    dialect: new PostgresDialect({
      pool: new pg.Pool({
        connectionString: url,
        max: 2,
        options: `-c search_path=${schema} ${settings}`,
      }),
    }),
  });
  const oauth = createPostgresStore(planned).oauth;
  if (!oauth) throw new Error("store has no oauth");
  return { planned, oauth };
}

/** Waits until the backend waits on a lock and `accept` takes the pids that block it. */
async function blockersOf(
  probe: pg.Client,
  pid: number,
  accept: (blockers: number[]) => boolean,
): Promise<number[]> {
  const deadline = Date.now() + 10_000;
  for (;;) {
    const { rows } = await probe.query<{ blockers: number[] }>(
      "SELECT pg_blocking_pids($1) AS blockers",
      [pid],
    );
    const blockers = rows[0]?.blockers ?? [];
    if (blockers.length > 0 && accept(blockers)) return blockers;
    if (Date.now() > deadline) throw new Error(`backend ${pid} did not reach the expected wait`);
    await new Promise((resolve) => setTimeout(resolve, 20));
  }
}

describe.skipIf(!url)("postgresql", () => {
  beforeAll(async () => {
    const admin = new pg.Client({ connectionString: url });
    await admin.connect();
    await admin.query(`CREATE SCHEMA ${schema}`);
    await admin.end();
    db = new Kysely<IdentkitDatabase>({
      dialect: new PostgresDialect({
        pool: new pg.Pool({ connectionString: url, max: 10, options: `-c search_path=${schema}` }),
      }),
    });
    const applied = await migrateIdentkit(db);
    expect(applied).toEqual([
      "0001_initial.sql",
      "0002_totp.sql",
      "0003_lockout_and_enrollment_revocation.sql",
      "0004_oidc_links.sql",
      "0005_api_tokens.sql",
      "0006_oauth.sql",
      "0007_device_sessions.sql",
      "0008_agents.sql",
      "0009_window_counts.sql",
      "0010_invitations_and_sign_in_links.sql",
      "0011_validate_otp_purpose.sql",
      "0012_otp_client.sql",
      "0013_recovery_codes.sql",
      "0014_totp_pending_purge.sql",
    ]);
    expect(await migrateIdentkit(db)).toEqual([]);
    store = createPostgresStore(db);
  });

  afterAll(async () => {
    if (db) {
      await sql.raw(`DROP SCHEMA ${schema} CASCADE`).execute(db);
      await db.destroy();
    }
  });

  runStoreContract("postgresql", () => requireStore());
  runStoreFlows("postgresql", requireStore);

  it("migrations: 0012 keeps earlier open flows, with clientDigest null", async () => {
    if (!url) throw new Error("no DATABASE_URL");
    const upgradeSchema = `identkit_upgrade_${tag()}`;
    const earlier = await mkdtemp(join(tmpdir(), "identkit-migrations-"));
    const admin = new pg.Client({ connectionString: url });
    await admin.connect();
    await admin.query(`CREATE SCHEMA ${upgradeSchema}`);
    const upgradeDb = new Kysely<IdentkitDatabase>({
      dialect: new PostgresDialect({
        pool: new pg.Pool({
          connectionString: url,
          max: 2,
          options: `-c search_path=${upgradeSchema}`,
        }),
      }),
    });
    try {
      for (const name of (await readdir(MIGRATIONS_DIR)).filter((n) => n < "0012_")) {
        await copyFile(join(MIGRATIONS_DIR, name), join(earlier, name));
      }
      expect(await migrateIdentkit(upgradeDb, { directory: earlier })).toContain(
        "0011_validate_otp_purpose.sql",
      );
      const createdAt = new Date("2030-01-01T00:00:00.000Z");
      const expiresAt = new Date("2030-01-01T00:10:00.000Z");
      await sql`INSERT INTO identkit_otp_flows (id, purpose, email, address_digest, session_id,
          code_digest, created_at, expires_at, attempts, max_attempts)
        VALUES ('old-flow', 'sign_in', 'old@example.org', 'old-addr', NULL, 'digest',
          ${createdAt}, ${expiresAt}, 0, 5)`.execute(upgradeDb);
      expect(await migrateIdentkit(upgradeDb)).toEqual([
        "0012_otp_client.sql",
        "0013_recovery_codes.sql",
        "0014_totp_pending_purge.sql",
      ]);
      const upgraded = createPostgresStore(upgradeDb);
      expect(await upgraded.otp.findById("old-flow")).toMatchObject({
        id: "old-flow",
        clientDigest: null,
        consumedAt: null,
      });
      expect((await upgraded.otp.reserveAttempt("old-flow", createdAt)).status).toBe("reserved");
    } finally {
      await upgradeDb.destroy();
      await admin.query(`DROP SCHEMA ${upgradeSchema} CASCADE`);
      await admin.end();
      await rm(earlier, { recursive: true, force: true });
    }
  });

  it("migrations: every object lands in the first search_path schema, none in public", async () => {
    if (!url) throw new Error("no DATABASE_URL");
    const target = `identkit_path_${tag()}`;
    const admin = new pg.Client({ connectionString: url });
    await admin.connect();
    await admin.query(`CREATE SCHEMA ${target}`);
    // public is on the path too: an unqualified CREATE must still land in the first schema.
    const pathDb = new Kysely<IdentkitDatabase>({
      dialect: new PostgresDialect({
        pool: new pg.Pool({
          connectionString: url,
          max: 2,
          options: `-c search_path=${target},public`,
        }),
      }),
    });
    const objectsIn = async (namespace: string) =>
      (
        await admin.query<{ relname: string }>(
          `SELECT c.relname FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
           WHERE n.nspname = $1 AND c.relname LIKE 'identkit%' ORDER BY c.relname`,
          [namespace],
        )
      ).rows.map((row) => row.relname);
    try {
      const publicBefore = await objectsIn("public");
      await migrateIdentkit(pathDb);
      expect(await objectsIn("public")).toEqual(publicBefore);

      const created = new Set(["identkit_migrations"]);
      for (const name of (await readdir(MIGRATIONS_DIR)).filter((n) => n.endsWith(".sql"))) {
        const text = await readFile(join(MIGRATIONS_DIR, name), "utf8");
        for (const match of text.matchAll(/CREATE TABLE (?:IF NOT EXISTS )?(identkit_\w+)/g)) {
          created.add(match[1] ?? "");
        }
      }
      const { rows } = await admin.query<{ table_name: string }>(
        `SELECT table_name FROM information_schema.tables WHERE table_schema = $1`,
        [target],
      );
      expect(new Set(rows.map((row) => row.table_name))).toEqual(created);
      expect(created.size).toBeGreaterThan(20);

      // The store reads and writes the same schema.
      const pathStore = createPostgresStore(pathDb);
      const id = `path-${tag()}`;
      await pathStore.accounts.insert({
        id,
        email: `${id}@example.org`,
        webauthnUserId: `${id}-wu`,
        status: "active",
        createdAt: new Date("2030-01-01T00:00:00.000Z"),
        personKeyDigest: null,
        assuranceLevel: null,
        identityVerifiedAt: null,
      });
      const { rows: stored } = await admin.query(
        `SELECT id FROM ${target}.identkit_accounts WHERE id = $1`,
        [id],
      );
      expect(stored).toHaveLength(1);
    } finally {
      await pathDb.destroy();
      await admin.query(`DROP SCHEMA ${target} CASCADE`);
      await admin.end();
    }
  });

  it("migrations: a run that waited for the lock skips the files of the other run", async () => {
    if (!url) throw new Error("no DATABASE_URL");
    const target = `identkit_race_${tag()}`;
    const options = `-c search_path=${target}`;
    const admin = new pg.Client({ connectionString: url });
    const other = new pg.Client({ connectionString: url, options });
    const pool = new pg.Pool({ connectionString: url, max: 2, options });
    pool.on("connect", (client) => {
      void client.query("SET default_transaction_isolation = 'repeatable read'");
    });
    const rrDb = new Kysely<IdentkitDatabase>({ dialect: new PostgresDialect({ pool }) });
    try {
      await admin.connect();
      await admin.query(`CREATE SCHEMA ${target}`);
      await other.connect();
      const shown = await sql<{
        default_transaction_isolation: string;
      }>`SHOW default_transaction_isolation`.execute(rrDb);
      expect(shown.rows[0]?.default_transaction_isolation).toBe("repeatable read");
      // The other run holds the migration lock while it applies every file.
      await other.query(`CREATE TABLE identkit_migrations (
        name text PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now())`);
      await other.query("BEGIN");
      await other.query("SELECT pg_advisory_xact_lock($1)", [MIGRATION_LOCK_KEY]);
      const files = (await readdir(MIGRATIONS_DIR)).filter((n) => n.endsWith(".sql")).toSorted();
      for (const name of files) {
        const text = await readFile(join(MIGRATIONS_DIR, name), "utf8");
        for (const statement of splitStatements(text)) {
          await other.query(statement);
        }
        await other.query("INSERT INTO identkit_migrations (name) VALUES ($1)", [name]);
      }
      const otherPid = await backendPid(other);
      const run = settle(migrateIdentkit(rrDb));
      await blockedBy(admin, [otherPid]);
      await other.query("COMMIT");
      const result = await run;
      if (!("value" in result)) throw result.error;
      expect(result.value).toEqual([]);
    } finally {
      await other.query("ROLLBACK").catch(() => undefined);
      await other.end().catch(() => undefined);
      await rrDb.destroy();
      await admin.query(`DROP SCHEMA IF EXISTS ${target} CASCADE`).catch(() => undefined);
      await admin.end().catch(() => undefined);
    }
  });

  it("migrations: a run whose table create collides with another run's goes on", async () => {
    if (!url) throw new Error("no DATABASE_URL");
    const target = `identkit_start_${tag()}`;
    const options = `-c search_path=${target}`;
    const admin = new pg.Client({ connectionString: url });
    const other = new pg.Client({ connectionString: url, options });
    const pool = new pg.Pool({ connectionString: url, max: 2, options });
    const runDb = new Kysely<IdentkitDatabase>({ dialect: new PostgresDialect({ pool }) });
    try {
      await admin.connect();
      await admin.query(`CREATE SCHEMA ${target}`);
      await other.connect();
      // The other run has created the table but not committed: the run's create waits on the
      // catalog row and, once the other run commits, fails with a unique violation.
      await other.query("BEGIN");
      await other.query(`CREATE TABLE identkit_migrations (
        name text PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now())`);
      const otherPid = await backendPid(other);
      const run = settle(migrateIdentkit(runDb));
      await blockedBy(admin, [otherPid]);
      await other.query("COMMIT");
      const result = await run;
      if (!("value" in result)) throw result.error;
      const files = (await readdir(MIGRATIONS_DIR)).filter((n) => n.endsWith(".sql")).toSorted();
      expect(result.value).toEqual(files);
    } finally {
      await other.query("ROLLBACK").catch(() => undefined);
      await other.end().catch(() => undefined);
      await runDb.destroy();
      await admin.query(`DROP SCHEMA IF EXISTS ${target} CASCADE`).catch(() => undefined);
      await admin.end().catch(() => undefined);
    }
  });

  it("migrations: the send gate and counter purges have an index on their age column", async () => {
    if (!db) throw new Error("database not initialised");
    const { rows } = await sql<{ indexdef: string }>`
      SELECT indexdef FROM pg_indexes
      WHERE tablename IN ('identkit_otp_send_gates', 'identkit_throttles')`.execute(db);
    const definitions = rows.map((row) => row.indexdef).join("\n");
    expect(definitions).toContain("(last_sent_at)");
    expect(definitions).toContain("(window_start)");
  });

  it("deleting an account row removes its device sessions", async () => {
    if (!db) throw new Error("database not initialised");
    const s = requireStore();
    const devices = s.deviceSessions;
    if (!devices) throw new Error("store has no deviceSessions");
    const at = new Date("2030-01-01T00:00:00.000Z");
    const id = `chain-${randomBytes(6).toString("hex")}`;
    await s.accounts.insert({
      id,
      email: `${id}@example.org`,
      webauthnUserId: `${id}-wu`,
      status: "active",
      createdAt: at,
      personKeyDigest: null,
      assuranceLevel: null,
      identityVerifiedAt: null,
    });
    const row = deviceRow(id, `${id}-digest`, at);
    const options = { maxLive: 10, at, idleSince: null, exclusiveDeviceId: false };
    expect((await devices.insert(row, options)).status).toBe("inserted");
    // Two refreshes retire the first digest.
    const update = (tokenDigest: string, previousTokenDigest: string) => ({
      tokenDigest,
      previousTokenDigest,
      absoluteExpiresAt: new Date(at.getTime() + 3_600_000),
      lastSeenAt: at,
      refreshedAt: at,
    });
    const read = { matched: "current" as const };
    expect(
      await devices.refresh(
        row.id,
        { ...read, tokenDigest: `${id}-digest`, previousTokenDigest: null },
        update(`${id}-digest-2`, `${id}-digest`),
      ),
    ).toBe(true);
    expect(
      await devices.refresh(
        row.id,
        { ...read, tokenDigest: `${id}-digest-2`, previousTokenDigest: `${id}-digest` },
        update(`${id}-digest-3`, `${id}-digest-2`),
      ),
    ).toBe(true);
    const k = db;
    const retiredRows = async () =>
      Number(
        (
          await k
            .selectFrom("identkit_device_retired_digests")
            .select((eb) => eb.fn.countAll<string>().as("n"))
            .where("session_id", "=", row.id)
            .executeTakeFirstOrThrow()
        ).n,
      );
    // The control: the rows exist before the delete.
    expect((await s.sessions.findById(row.id))?.kind).toBe("device");
    expect(await retiredRows()).toBe(1);
    expect((await devices.findByAnyDigest(`${id}-digest`))?.matched).toBe("retired");
    await db.deleteFrom("identkit_accounts").where("id", "=", id).execute();
    expect(await s.sessions.findById(row.id)).toBeNull();
    expect(await devices.findByAnyDigest(`${id}-digest-3`)).toBeNull();
    expect(await devices.findByAnyDigest(`${id}-digest`)).toBeNull();
    expect(await retiredRows()).toBe(0);
  });

  it("deleting an account row removes its recovery codes", async () => {
    if (!db) throw new Error("database not initialised");
    const codes = requireStore().recoveryCodes;
    if (!codes) throw new Error("store has no recoveryCodes");
    const at = new Date("2030-01-01T00:00:00.000Z");
    const id = `recovery-${randomBytes(6).toString("hex")}`;
    await requireStore().accounts.insert({
      id,
      email: `${id}@example.org`,
      webauthnUserId: `${id}-wu`,
      status: "active",
      createdAt: at,
      personKeyDigest: null,
      assuranceLevel: null,
      identityVerifiedAt: null,
    });
    await codes.replaceSet(id, [
      {
        id: `${id}-1`,
        accountId: id,
        setId: `${id}-set`,
        codeDigest: `${id}-d1`,
        createdAt: at,
        usedAt: null,
      },
    ]);
    // The control: the row exists before the delete.
    expect((await codes.summary(id))?.total).toBe(1);
    await db.deleteFrom("identkit_accounts").where("id", "=", id).execute();
    expect(await codes.summary(id)).toBeNull();
  });

  it("recovery codes: replaceSet waits for the account row lock", async () => {
    const database = db;
    if (!database) throw new Error("database not initialised");
    const codes = requireStore().recoveryCodes;
    if (!codes) throw new Error("store has no recoveryCodes");
    const t = setup({ store: requireStore() });
    const created = await t.ik.accounts.create({ email: "pg-recovery-lock@example.org" });
    if (created.status !== "created") throw new Error("not created");
    const accountId = created.account.id;
    const at = t.clock.now();
    const row = (suffix: string) => ({
      id: `${accountId}-${suffix}`,
      accountId,
      setId: `${accountId}-set-${suffix}`,
      codeDigest: `${accountId}-digest-${suffix}`,
      createdAt: at,
      usedAt: null,
    });

    // A transaction that holds the account row lock, as a running `replaceSet` does, and inserts
    // its set only after the second call started.
    let lockTaken!: () => void;
    const locked = new Promise<void>((resolve) => (lockTaken = resolve));
    let release!: () => void;
    const released = new Promise<void>((resolve) => (release = resolve));
    const holder = database.transaction().execute(async (trx) => {
      await trx
        .selectFrom("identkit_accounts")
        .select("id")
        .where("id", "=", accountId)
        .forUpdate()
        .executeTakeFirst();
      lockTaken();
      await released;
      const held = row("held");
      await trx
        .insertInto("identkit_recovery_codes")
        .values({
          id: held.id,
          account_id: accountId,
          set_id: held.setId,
          code_digest: held.codeDigest,
          created_at: at,
          used_at: null,
        })
        .execute();
    });
    await locked;

    let settled = false;
    const replacing = codes.replaceSet(accountId, [row("next")]).then((deleted) => {
      settled = true;
      return deleted;
    });
    try {
      await new Promise((resolve) => setTimeout(resolve, 300));
      // Without the row lock the delete would finish now and miss the set inserted below.
      expect(settled).toBe(false);
    } finally {
      // Never leave the transaction open: it would block the schema drop.
      release();
      await holder;
    }
    expect(await replacing).toBe(1);
    expect(await codes.summary(accountId)).toMatchObject({ setId: row("next").setId, total: 1 });
  });

  it("oauth: deleting an account row removes its grants, access tokens and codes", async () => {
    if (!db) throw new Error("database not initialised");
    const k = db;
    const result = await oauthRowsAfterAccountDelete(
      requireStore(),
      async (accountId) => {
        await k.deleteFrom("identkit_accounts").where("id", "=", accountId).execute();
      },
      async (table, column, value) => {
        const { rows } = await sql<{ n: string }>`
          SELECT count(*) AS n FROM ${sql.table(table)} WHERE ${sql.ref(column)} = ${value}`.execute(
          k,
        );
        return Number(rows[0]?.n);
      },
    );
    // The control: the rows exist before the delete.
    expect(result.before).toEqual({ grants: 1, accessTokens: 1, codes: 1 });
    expect(result.after).toEqual({ grants: 0, accessTokens: 0, codes: 0 });
    // The client belongs to no account and stays.
    expect(result.client).not.toBeNull();
  });

  // Each case waits for a real lock; the timeout leaves room for blockedBy's own deadline.
  describe("oauth lock order with real transactions", { timeout: 20_000 }, () => {
    it("deleteClient against a replacing insertGrant: no deadlock, the insert fails on the client", async () => {
      // 2462828: insertGrant locks the client before it deletes the grant it replaces. Without
      // that, it would hold the old grant's row lock while its foreign key check waits on the
      // client, and deleteClient would wait on the old grant: a deadlock.
      const oauth = oauthStore();
      const accountId = await lockAccount(`acc-${tag()}`);
      const client = lockClient(`client-${tag()}`);
      expect(await oauth.insertClient(client)).toBe("inserted");
      const old = lockGrant(accountId, client.id);
      await oauth.insertGrant(old, lockToken(old.id), { maxOtherGrants: 10, at: new Date() });
      const holder = await connection();
      const probe = await connection();
      try {
        // deleteClient's first step: the client row FOR UPDATE.
        await holder.query("BEGIN ISOLATION LEVEL READ COMMITTED");
        await holder.query("SELECT id FROM identkit_oauth_clients WHERE id = $1 FOR UPDATE", [
          client.id,
        ]);
        const replacing = lockGrant(accountId, client.id);
        const inserting = settle(
          oauth.insertGrant(replacing, lockToken(replacing.id), {
            maxOtherGrants: 10,
            at: new Date(),
          }),
        );
        await blockedBy(probe, [await backendPid(holder)]);
        // deleteClient's next steps: the client's grants, then the client. With the fix the
        // insert holds no grant row lock, so these do not wait.
        await holder.query("DELETE FROM identkit_oauth_grants WHERE client_id = $1", [client.id]);
        await holder.query("DELETE FROM identkit_oauth_clients WHERE id = $1", [client.id]);
        await holder.query("COMMIT");
        const result = await inserting;
        expect(result).toMatchObject({
          error: expect.objectContaining({
            message: "oauth grant references a missing client",
          }),
        });
        const { rows } = await probe.query(
          "SELECT id FROM identkit_oauth_grants WHERE client_id = $1",
          [client.id],
        );
        expect(rows).toEqual([]);
      } finally {
        await holder.query("ROLLBACK").catch(() => undefined);
        await holder.end();
        await probe.end();
      }
    });

    it("purge against a grant insert that commits during the wait keeps the client and the grant", async () => {
      // ff326f6: the candidate lock waits on the insert's key share lock on the client, and the
      // delete is a second statement whose snapshot sees the committed grant. A single DELETE
      // would cascade it.
      const oauth = oauthStore();
      const accountId = await lockAccount(`acc-${tag()}`);
      const other = await lockAccount(`acc-${tag()}`);
      const idle = lockClient(`client-${tag()}`);
      const elsewhere = lockClient(`client-${tag()}`, { lastUsedAt: new Date() });
      await oauth.insertClient(idle);
      await oauth.insertClient(elsewhere);
      const parked = lockGrant(other, elsewhere.id);
      await oauth.insertGrant(parked, lockToken(parked.id), {
        maxOtherGrants: 10,
        at: new Date(),
      });
      const holder = await connection();
      const probe = await connection();
      try {
        // Parks the insert below on its access token: this uncommitted row has the same digest.
        const digest = `access-${tag()}`;
        await holder.query("BEGIN ISOLATION LEVEL READ COMMITTED");
        await holder.query(
          `INSERT INTO identkit_oauth_access_tokens
             (digest, grant_id, generation, scopes, created_at, expires_at)
           VALUES ($1, $2, 1, '{mcp:read}', now(), now() + interval '1 hour')`,
          [digest, parked.id],
        );
        const holderPid = await backendPid(holder);
        const grant = lockGrant(accountId, idle.id);
        const inserting = settle(
          oauth.insertGrant(grant, lockToken(grant.id, digest), {
            maxOtherGrants: 10,
            at: new Date(),
          }),
        );
        // The insert holds the account and client locks and waits on the token digest.
        const insertPid = await blockedBy(probe, [holderPid]);
        const purging = settle(oauth.purge(purgeBounds()));
        await blockedBy(probe, [insertPid], [holderPid]);
        await holder.query("ROLLBACK");
        expect(await inserting).toMatchObject({ value: { status: "inserted" } });
        const purged = await purging;
        if (!("value" in purged)) throw purged.error;
        expect(purged.value.clients.map((c) => c.id)).not.toContain(idle.id);
        expect(await oauth.findClient(idle.id)).not.toBeNull();
        expect(await oauth.findGrant(grant.id)).not.toBeNull();
      } finally {
        await holder.query("ROLLBACK").catch(() => undefined);
        await holder.end();
        await probe.end();
      }
    });

    it("purge against an approval's last-use write keeps the client", async () => {
      // The candidate lock waits on the row lock of the last-use write. This fails only if no
      // statement checks the date rule again after that wait, for example a delete by id alone
      // after an unlocked candidate read.
      const oauth = oauthStore();
      const idle = lockClient(`client-${tag()}`);
      await oauth.insertClient(idle);
      const holder = await connection();
      const probe = await connection();
      try {
        await holder.query("BEGIN ISOLATION LEVEL READ COMMITTED");
        await holder.query("UPDATE identkit_oauth_clients SET last_used_at = now() WHERE id = $1", [
          idle.id,
        ]);
        const purging = settle(oauth.purge(purgeBounds()));
        await blockedBy(probe, [await backendPid(holder)]);
        await holder.query("COMMIT");
        const purged = await purging;
        if (!("value" in purged)) throw purged.error;
        expect(purged.value.clients.map((c) => c.id)).not.toContain(idle.id);
        expect(await oauth.findClient(idle.id)).not.toBeNull();
      } finally {
        await holder.query("ROLLBACK").catch(() => undefined);
        await holder.end();
        await probe.end();
      }
    });

    it("purge locks only clients without a live grant or code, in id order", async () => {
      const { oauth, busy, first, second } = await threeIdleClients();
      const holder = await connection();
      const probe = await connection();
      try {
        // The order half needs `second` before `first` on disk, so that a scan without the
        // id order would lock `second` first.
        expect(await heapOrder(probe, [first.id, second.id])).toEqual([second.id, first.id]);
        await holder.query("BEGIN ISOLATION LEVEL READ COMMITTED");
        await holder.query("SELECT id FROM identkit_oauth_clients WHERE id = $1 FOR UPDATE", [
          first.id,
        ]);
        const purging = settle(oauth.purge(purgeBounds()));
        await blockedBy(probe, [await backendPid(holder)]);
        // The purge waits at `first`. It never locked the busy client, which sorts before it,
        // and not yet the second, which sorts after it (and lies first on disk).
        await probe.query("BEGIN");
        for (const c of [busy, second]) {
          await expect(
            probe.query("SELECT id FROM identkit_oauth_clients WHERE id = $1 FOR UPDATE NOWAIT", [
              c.id,
            ]),
            c.id,
          ).resolves.toMatchObject({ rowCount: 1 });
        }
        await probe.query("ROLLBACK");
        await holder.query("COMMIT");
        const purged = await purging;
        if (!("value" in purged)) throw purged.error;
        const mine = purged.value.clients
          .map((c) => c.id)
          .filter((id) => id.startsWith(first.id.slice(0, -2)));
        expect(mine.toSorted()).toEqual([first.id, second.id]);
        expect(await oauth.findClient(busy.id)).not.toBeNull();
      } finally {
        await probe.query("ROLLBACK").catch(() => undefined);
        await holder.query("ROLLBACK").catch(() => undefined);
        await holder.end();
        await probe.end();
      }
    });

    it("two overlapping purges that scan in opposite orders lock in id order and never deadlock", async () => {
      // One purge scans the clients in heap order (`second` first), the other by primary key
      // (`first` first). Only the id order of the candidate lock keeps them from a cycle:
      // without it, each holds the client that the other waits for, and one fails with 40P01.
      const { busy, first, second } = await threeIdleClients();
      const heap = plannedStore(
        "-c enable_indexscan=off -c enable_indexonlyscan=off -c enable_bitmapscan=off " +
          "-c enable_hashjoin=off -c enable_mergejoin=off",
      );
      const byKey = plannedStore(
        "-c enable_seqscan=off -c enable_bitmapscan=off " +
          "-c enable_hashjoin=off -c enable_mergejoin=off",
      );
      const holdFirst = await connection();
      const holdSecond = await connection();
      const probe = await connection();
      try {
        const bounds = purgeBounds();
        expect(await heapOrder(probe, [first.id, second.id])).toEqual([second.id, first.id]);
        // No other client would take part in the lock order.
        expect(await purgeCandidates(probe, bounds)).toEqual([first.id, second.id]);
        for (const [held, c] of [
          [holdFirst, first],
          [holdSecond, second],
        ] as const) {
          await held.query("BEGIN ISOLATION LEVEL READ COMMITTED");
          await held.query("SELECT id FROM identkit_oauth_clients WHERE id = $1 FOR UPDATE", [
            c.id,
          ]);
        }
        const firstPid = await backendPid(holdFirst);
        const secondPid = await backendPid(holdSecond);
        const one = settle(heap.oauth.purge(bounds));
        const onePid = await blockedBy(probe, [firstPid, secondPid]);
        const two = settle(byKey.oauth.purge(bounds));
        const twoPid = await blockedBy(probe, [firstPid, secondPid, onePid], [onePid]);
        await holdFirst.query("COMMIT");
        // Wait until the second purge waits on something other than the holder of `first`:
        // with the id order on the first purge, without it on the client `second`, after it
        // locked `first`. Only then the holder of `second` lets the first purge go on.
        await blockersOf(probe, twoPid, (blockers) => !blockers.includes(firstPid));
        await holdSecond.query("COMMIT");
        const results = [await one, await two];
        const prefix = first.id.slice(0, -2);
        const deleted: string[] = [];
        for (const result of results) {
          if (!("value" in result)) throw result.error;
          deleted.push(
            ...result.value.clients.map((c) => c.id).filter((id) => id.startsWith(prefix)),
          );
        }
        expect(deleted.toSorted()).toEqual([first.id, second.id]);
        expect(await oauthStore().findClient(busy.id)).not.toBeNull();
      } finally {
        for (const held of [holdFirst, holdSecond]) {
          await held.query("ROLLBACK").catch(() => undefined);
          await held.end();
        }
        await probe.end();
        await heap.planned.destroy();
        await byKey.planned.destroy();
      }
    });
  });

  it("enrollment: revokeAllForAccount waits for the account row lock that issue takes", async () => {
    const database = db;
    if (!database) throw new Error("database not initialised");
    const t = setup({ store: requireStore() });
    const created = await t.ik.accounts.create({ email: "pg-enrollment@example.org" });
    if (created.status !== "created") throw new Error("not created");
    const accountId = created.account.id;
    const at = t.clock.now();

    // A transaction that holds the account row lock, as a running `issue` does, and inserts a
    // token only after the revocation started.
    let lockTaken!: () => void;
    const locked = new Promise<void>((resolve) => (lockTaken = resolve));
    let release!: () => void;
    const released = new Promise<void>((resolve) => (release = resolve));
    const holder = database.transaction().execute(async (trx) => {
      await trx
        .selectFrom("identkit_accounts")
        .select("id")
        .where("id", "=", accountId)
        .forUpdate()
        .executeTakeFirst();
      lockTaken();
      await released;
      await trx
        .insertInto("identkit_enrollment_tokens")
        .values({
          token_digest: `pg-lock-${randomBytes(8).toString("hex")}`,
          account_id: accountId,
          created_at: at,
          expires_at: new Date(at.getTime() + 60_000),
          consumed_at: null,
          revoked_at: null,
        })
        .execute();
    });
    await locked;

    let settled = false;
    const revoking = requireStore()
      .enrollment.revokeAllForAccount(accountId, at)
      .then((count) => {
        settled = true;
        return count;
      });
    try {
      await new Promise((resolve) => setTimeout(resolve, 300));
      // Without the row lock the revocation would finish now and miss the token below.
      expect(settled).toBe(false);
    } finally {
      // Never leave the transaction open: it would block the schema drop.
      release();
      await holder;
    }
    expect(await revoking).toBe(1);
  });
  it("oidc links: exclusive inserts keep one link per account under a REPEATABLE READ default", async () => {
    const rr = repeatableReadDb();
    try {
      const shown = await sql<{
        default_transaction_isolation: string;
      }>`SHOW default_transaction_isolation`.execute(rr);
      expect(shown.rows[0]?.default_transaction_isolation).toBe("repeatable read");
      const rrStore = createPostgresStore(rr);
      const links = rrStore.oidcLinks;
      if (!links) throw new Error("store has no oidcLinks");
      const t = setup({ store: requireStore() });
      const created = await t.ik.accounts.create({ email: "pg-oidc-rr@example.org" });
      if (created.status !== "created") throw new Error("not created");
      const accountId = created.account.id;
      const link = (n: number): OidcLinkRecord => ({
        id: `pg-rr-link-${n}-${randomBytes(4).toString("hex")}`,
        accountId,
        linkKey: JSON.stringify(["google", `pg-rr-${n}-${randomBytes(4).toString("hex")}`]),
        provider: "google",
        issuer: "https://accounts.google.com",
        subject: `pg-rr-${n}`,
        tenantId: null,
        source: "sign_in",
        createdAt: new Date(),
      });

      // Hold the account row lock, so both inserts take their snapshot before either commits.
      let release!: () => void;
      const released = new Promise<void>((resolve) => (release = resolve));
      let lockTaken!: () => void;
      const locked = new Promise<void>((resolve) => (lockTaken = resolve));
      const holder = rr.transaction().execute(async (trx) => {
        await trx
          .selectFrom("identkit_accounts")
          .select("id")
          .where("id", "=", accountId)
          .forUpdate()
          .executeTakeFirst();
        lockTaken();
        await released;
      });
      await locked;
      const inserts = [1, 2].map((n) => links.insert(link(n), { exclusive: true }));
      await new Promise((resolve) => setTimeout(resolve, 300));
      release();
      await holder;
      const results = await Promise.all(inserts);
      expect(results.toSorted()).toEqual(["account_has_link", "inserted"]);
      expect(await links.listByAccount(accountId)).toHaveLength(1);
    } finally {
      await rr.destroy();
    }
  });

  describe("challenges: a purge and a consume of one row under a REPEATABLE READ default", () => {
    it("the purge deletes first; the consume answers null", () => challengeRace("purge"), 15_000);
    it(
      "the consume deletes first; the purge skips the row",
      () => challengeRace("consume"),
      15_000,
    );
  });

  describe("account lock: two calls for one account under a REPEATABLE READ default", () => {
    const at = new Date("2026-01-01T00:00:00.000Z");
    const issue = (accountId: string) => (rrStore: IdentkitStore) =>
      rrStore.enrollment.issue({
        tokenDigest: `pg-rr-enroll-${tag()}`,
        accountId,
        createdAt: at,
        expiresAt: new Date(at.getTime() + 60_000),
        consumedAt: null,
        revokedAt: null,
      });

    it("two enrollment issues leave one open token", async () => {
      const accountId = await newAccount("issue");
      await accountLockRace(accountId, issue(accountId), issue(accountId));
      expect(await openTokens(accountId)).toBe(1);
    }, 15_000);

    it("a revocation also ends the token that a concurrent issue committed", async () => {
      const accountId = await newAccount("revoke");
      await accountLockRace(accountId, issue(accountId), (rrStore) =>
        rrStore.enrollment.revokeAllForAccount(accountId, at),
      );
      expect(await openTokens(accountId)).toBe(0);
    }, 15_000);

    it("two recovery code replacements leave one set", async () => {
      const accountId = await newAccount("codes");
      const replace = (set: string) => (rrStore: IdentkitStore) => {
        if (!rrStore.recoveryCodes) throw new Error("store has no recoveryCodes");
        return rrStore.recoveryCodes.replaceSet(accountId, [
          {
            id: `${accountId}-${set}`,
            accountId,
            setId: `${accountId}-set-${set}`,
            codeDigest: `${accountId}-digest-${set}`,
            createdAt: at,
            usedAt: null,
          },
        ]);
      };
      await accountLockRace(accountId, replace("a"), replace("b"));
      if (!db) throw new Error("database not initialised");
      const rows = await db
        .selectFrom("identkit_recovery_codes")
        .select("set_id")
        .where("account_id", "=", accountId)
        .execute();
      expect(rows.map((r) => r.set_id)).toEqual([`${accountId}-set-b`]);
    }, 15_000);
  });
});
