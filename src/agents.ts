import { z } from "zod";
import { toAccountView, type AccountView } from "./accounts.js";
import { addSeconds } from "./clock.js";
import type { StepUpMethod } from "./config.js";
import type { Context } from "./context.js";
import { randomId, randomToken } from "./crypto.js";
import { InvalidArgumentError, NotConfiguredError, OperationRolledBackError } from "./errors.js";
import type { Sessions, SessionView } from "./sessions.js";
import type {
  AgentDigestAlgorithm,
  AgentRecord,
  AgentSource,
  IdentkitStore,
} from "./storage/types.js";
import {
  allowedScopesSchema,
  checkTokenName,
  checkTokenScopes,
  emitBestEffort,
  isPrefixedToken,
  legacyDigest,
  matchStoredToken,
  requireDate,
  requireId,
  SHA256_HEX,
  tokenPrefixSchema,
  unique,
  type BestEffortAuditHandler,
} from "./token-parts.js";

const DAY_SECONDS = 86_400;
/** Agent ids and references: 1 to 128 visible ASCII characters. */
const VISIBLE_ID = /^[\x21-\x7e]{1,128}$/;
/** Most agents that `list` returns, and the largest `purge` batch. */
const MAX_LIST_LIMIT = 1000;
const MAX_PURGE_LIMIT = 10_000;
const DEFAULT_PURGE_LIMIT = 1000;

/**
 * Options of `createIdentkit({ agents })`. Every value but `prefix` and `allowedScopes` has a
 * default; see the README section "Delegated agents".
 */
export const agentOptionsSchema = z
  .object({
    /**
     * Starts every agent token, for example `agt_`. Required: no default, so a consumer that
     * imports tokens of an earlier system keeps their prefix. A letter, then letters, digits or
     * `_`, at most 32 characters. Must not overlap `apiTokens.prefix`, an OAuth prefix or the
     * device session prefix.
     */
    prefix: tokenPrefixSchema,
    /**
     * The scopes an agent may carry. Opaque strings for identkit: 1 to 128 visible ASCII
     * characters, no space. `validate` returns only the stored scopes that are still listed.
     */
    allowedScopes: allowedScopesSchema,
    /** Longest lifetime that `create` accepts, in days. Default 30. */
    maxExpiryDays: z.number().int().min(1).max(365).default(30),
    /** Live agents per account (neither revoked nor expired). Default 20. */
    maxActivePerAccount: z.number().int().min(1).max(1000).default(20),
    /**
     * Step-up methods that `create` and `rotateToken` accept. Narrows the policy's
     * `stepUpMethods`, never widens them. Default: the policy's.
     */
    stepUpMethods: z
      .array(z.enum(["email_otp", "passkey", "totp"]))
      .min(1)
      .refine(unique, { message: "stepUpMethods must not repeat a method" })
      .optional(),
    /**
     * `create` and `rotateToken` need a step-up within `stepUp.validitySeconds`. Default true.
     * Set false only if you check a fresh step-up yourself before the call.
     */
    requireStepUp: z.boolean().default(true),
    /** A policy that can refuse `create` and `rotateToken`. Must return a boolean. */
    admit: z
      .custom<AgentAdmitHook>((value) => typeof value === "function", {
        message: "admit must be a function",
      })
      .optional(),
    /** `validate` writes `lastUsedAt` at most once per this many seconds. Default 3600. */
    lastUsedIntervalSeconds: z.number().int().min(0).max(DAY_SECONDS).default(3600),
    /**
     * Accept imported agents whose digest is an unkeyed SHA-256 (see `import`). Default false.
     * Such digests are weaker; turn this off once the imported tokens are rotated.
     */
    acceptLegacyDigests: z.boolean().default(false),
    /** `purge` deletes agents that ended (revoked or expired) this many days ago. Default 90. */
    retentionDays: z.number().int().min(1).max(3650).default(90),
    /**
     * Receives the error when the audit sink refuses `agent.used`, with the event. `validate`
     * still returns `valid`: that event is best effort. `validate` awaits the call and drops
     * what it throws; keep it quick.
     */
    onAuditError: z
      .custom<BestEffortAuditHandler>((value) => typeof value === "function", {
        message: "onAuditError must be a function",
      })
      .optional(),
    /**
     * Receives a store error of the `lastUsedAt` write of `validate`, which is best effort:
     * `validate` still returns `valid`. Without this option the error is dropped.
     */
    onStoreError: z
      .custom<AgentStoreErrorHandler>((value) => typeof value === "function", {
        message: "onStoreError must be a function",
      })
      .optional(),
  })
  .strict();

export type AgentOptions = z.input<typeof agentOptionsSchema>;
export type AgentSettings = z.output<typeof agentOptionsSchema>;

/** What the `admit` policy sees. `agentId` is the new id at `create`. */
export interface AgentAdmitRequest {
  operation: "create" | "rotate";
  account: AccountView;
  agentId: string;
  scopes: string[];
  ref: string | null;
}

export type AgentAdmitHook = (request: AgentAdmitRequest) => boolean | Promise<boolean>;

/** See the option `onStoreError`. */
export type AgentStoreErrorHandler = (
  error: unknown,
  write: { kind: "agent_last_used"; agentId: string },
) => void | Promise<void>;

/** What a consumer sees of an agent. Never contains the token or its digest. */
export interface AgentView {
  id: string;
  /** The principal: the account the agent acts for. */
  accountId: string;
  name: string;
  /** As stored, in the order given at creation. */
  scopes: string[];
  /** Your opaque reference, for example the id of your own grant for the agent. */
  ref: string | null;
  createdAt: Date;
  expiresAt: Date;
  /** The last use that `validate` recorded; it records at most one per interval. */
  lastUsedAt: Date | null;
  /** The session that created the agent; null for an import. */
  createdBySessionId: string | null;
  source: AgentSource;
  /** True for an imported agent whose digest is an unkeyed SHA-256. Rotate its token. */
  legacyDigest: boolean;
  revokedAt: Date | null;
  revokeReason: string | null;
}

/**
 * `no_session`: the session token is not a live interactive session, or the session ended
 * (revoked or past its absolute expiry) before the agent was stored. `step_up_required`: no
 * step-up within `stepUp.validitySeconds` by an allowed method. `limit_reached`: the account has
 * `maxActivePerAccount` live agents. `account_disabled`: the account is not active.
 * `refused_by_policy`: `admit` said no. `id_taken`: the id you chose exists. Nothing was stored
 * for any status but `created`.
 */
export type CreateAgentResult =
  /** `token` is returned once and never stored; hand it to the agent now. */
  | { status: "created"; token: string; agent: AgentView }
  | { status: "no_session" }
  | { status: "step_up_required" }
  | { status: "limit_reached" }
  | { status: "account_disabled" }
  | { status: "refused_by_policy" }
  | { status: "id_taken" };

/**
 * `malformed`: not a string of the configured format; identkit made no digest and no read.
 * `unknown`: no agent has this token. `ambiguous`: more than one stored agent matches (an import
 * stored one token twice); identkit refuses rather than pick one. `no_allowed_scope`: none of
 * the agent's scopes is in the current `allowedScopes`.
 */
export type AgentRefusal =
  | "malformed"
  | "unknown"
  | "ambiguous"
  | "revoked"
  | "expired"
  | "account_disabled"
  | "no_allowed_scope";

export type ValidateAgentResult =
  | {
      status: "valid";
      /** The account the agent acts for. */
      principal: { accountId: string };
      agent: { id: string; name: string };
      /**
       * The agent's scopes that the current `allowedScopes` still lists, in stored order.
       * identkit does not know the principal's rights: intersect these (or your grant behind
       * `ref`) with the principal's current rights on every decision.
       */
      scopes: string[];
      ref: string | null;
      expiresAt: Date;
    }
  | { status: "refused"; reason: AgentRefusal };

/**
 * `not_found`: no agent with this id belongs to the session's account. `ended`: the agent is
 * revoked or expired. `account_disabled`: the account is not active (as at `create`).
 * `conflict`: a concurrent rotation or revoke changed the agent first; nothing changed.
 */
export type RotateAgentTokenResult =
  | { status: "rotated"; token: string; agent: AgentView }
  | { status: "no_session" }
  | { status: "step_up_required" }
  | { status: "not_found" }
  | { status: "ended" }
  | { status: "account_disabled" }
  | { status: "refused_by_policy" }
  | { status: "conflict" };

interface ImportAgentBase {
  /** Kept as given (1 to 128 visible ASCII characters), so ids your logs name stay valid. */
  id: string;
  accountId: string;
  name: string;
  scopes: string[];
  ref?: string | null;
  /** Must be in the future and at most `maxExpiryDays` from now. */
  expiresAt: Date;
  /** Default: now. Must not be in the future. */
  createdAt?: Date;
  /** Must not be in the future, nor before `createdAt` if that is given. */
  lastUsedAt?: Date | null;
}

/**
 * An agent of an earlier system. With `token` (the plaintext, `prefix` plus 43 base64url
 * characters), identkit stores the keyed HMAC, as for a new agent. With `sha256Digest`
 * (lowercase or uppercase hex of the unkeyed SHA-256 of the whole token), it stores that weaker
 * digest; this needs the option `acceptLegacyDigests`.
 */
export type ImportAgentInput =
  | (ImportAgentBase & { token: string; sha256Digest?: never })
  | (ImportAgentBase & { sha256Digest: string; token?: never });

export type ImportAgentResult =
  | { status: "imported"; agent: AgentView }
  /** The account holds this agent with this token already and it is live. Nothing changed. */
  | { status: "already_imported"; agent: AgentView }
  /** The account held this agent and it was revoked. It stays revoked. */
  | { status: "revoked" }
  /** An agent with this id exists with another account or another token. Nothing changed. */
  | { status: "id_taken" }
  /** Another agent (another id or account) holds this token. Nothing changed. */
  | { status: "digest_taken" }
  | { status: "expired" }
  | { status: "limit_reached" }
  | { status: "no_account" }
  | { status: "account_disabled" };

export interface CreateAgentInput {
  /** A live interactive session of the principal, with a fresh step-up (see `requireStepUp`). */
  sessionToken: string;
  /** A label, at most 64 characters, no control, format or separator characters. */
  name: string;
  /** A non-empty subset of `allowedScopes`. */
  scopes: string[];
  /** An integer from 1 to `maxExpiryDays`. */
  expiresInDays: number;
  /** Your opaque reference, 1 to 128 visible ASCII characters. */
  ref?: string;
  /** Your id for the agent, 1 to 128 visible ASCII characters; default random. */
  id?: string;
}

/**
 * Delegated agents: identities that act for an account (the principal) with their own token
 * and scopes. `validate` returns the principal and the agent apart, so no caller can mistake an
 * agent for its person; `apiTokens.verify` and `sessions.validate` refuse agent tokens.
 * Every call but `create`, `rotateToken` and `validate` takes bare ids and trusts its caller.
 */
export interface Agents {
  /** Needs a live interactive session with a fresh step-up; identkit checks both. */
  create(input: CreateAgentInput): Promise<CreateAgentResult>;
  /**
   * Checks an agent token. One read (with the account status), and at most one write for
   * `lastUsedAt`, which is best effort (see `onStoreError`), as is `agent.used` (see
   * `onAuditError`).
   */
  validate(token: string): Promise<ValidateAgentResult>;
  /**
   * Administrative, bare id. Live agents of the account (neither revoked nor expired), or all
   * with `includeEnded`, oldest first, at most `limit` (1 to 1000, default
   * `maxActivePerAccount`).
   */
  list(
    accountId: string,
    options?: { includeEnded?: boolean; limit?: number },
  ): Promise<AgentView[]>;
  /** Administrative, bare id. */
  get(agentId: string): Promise<AgentView | null>;
  /** Administrative, bare ids. Returns true if this call revoked the agent. `by` sets the reason. */
  revoke(input: {
    accountId: string;
    agentId: string;
    by: "principal" | "administrator";
  }): Promise<boolean>;
  /**
   * Administrative, bare id. Revokes every agent of the account; returns how many this call
   * revoked. `sessions.revokeAll` does not end agents: call this on sign-out everywhere if your
   * agents should end then, after `sessions.revokeAll` (never before it: a `create` in flight
   * could store its agent between the two calls). `by` (default `administrator`) goes into each
   * event as `method`.
   */
  revokeAll(accountId: string, options?: { by?: "principal" | "administrator" }): Promise<number>;
  /**
   * A new token, same agent id. Needs a fresh step-up of a session of the principal. JWTs
   * minted from the old token then refuse at `jwt.verify` with `checkSource`.
   */
  rotateToken(input: { sessionToken: string; agentId: string }): Promise<RotateAgentTokenResult>;
  /** Administrative: records an agent of an earlier system. Idempotent. */
  import(input: ImportAgentInput): Promise<ImportAgentResult>;
  /**
   * Deletes agents that ended (revoked or expired) at least `retentionDays` ago, at most
   * `limit` per call (1 to 10000, default 1000). Call it until it deletes fewer than `limit`.
   */
  purge(input?: { limit?: number }): Promise<{ deleted: number }>;
}

/** The internal parts that `jwt.issue` and `jwt.verify` use. */
export interface AgentInternals {
  /** Like `validate` (and a use, as there), with the stored record; null when refused. */
  load(token: string): Promise<{ record: AgentRecord; scopes: string[] } | null>;
  /** An agent by id that `validate` would accept (same refusals), without a write. */
  loadById(agentId: string): Promise<AgentRecord | null>;
  /**
   * The value of the JWT claim `agent_token_binding` for the agent's current token: 32 hex
   * characters of the keyed digest (purpose `agent-jwt-binding`) of the stored token digest. A
   * rotation changes it, so `jwt.verify` with `checkSource` refuses tokens minted before it.
   */
  tokenBinding(record: AgentRecord): Promise<string>;
}

type AgentStore = NonNullable<IdentkitStore["agents"]>;

const notConfigured = () => Promise.reject(new NotConfiguredError("agents"));

/** The service behind `identkit.agents` when the `agents` option is missing. */
export function unconfiguredAgents(): Agents {
  return {
    create: notConfigured,
    validate: notConfigured,
    list: notConfigured,
    get: notConfigured,
    revoke: notConfigured,
    revokeAll: notConfigured,
    rotateToken: notConfigured,
    import: notConfigured,
    purge: notConfigured,
  };
}

/** Checks the `agents` option. Throws `InvalidArgumentError` for invalid options. */
export function parseAgentOptions(options: unknown): AgentSettings {
  const parsed = agentOptionsSchema.safeParse(options);
  if (!parsed.success) {
    const issue = parsed.error.issues[0];
    throw new InvalidArgumentError(
      `agents: ${issue ? `${issue.path.join(".")} ${issue.message}`.trim() : "invalid options"}`,
    );
  }
  return parsed.data;
}

/**
 * Revokes every agent of the account if the store has agents, also when the `agents` option is
 * not set (agents of an earlier configuration must end too). Returns their ids.
 */
export async function revokeAllAgents(
  ctx: Context,
  accountId: string,
  reason: string,
): Promise<string[]> {
  const store = ctx.store.agents;
  if (!store) return [];
  return store.revokeAllForAccount(accountId, ctx.clock.now(), reason);
}

/**
 * Records `agent.revoked` for each id. A throwing sink does not skip the other events; the
 * first error goes up after all of them.
 */
export async function emitAgentsRevoked(
  ctx: Context,
  accountId: string,
  agentIds: readonly string[],
  reason: string,
  method?: string,
): Promise<void> {
  let failure: { error: unknown } | null = null;
  for (const agentId of agentIds) {
    try {
      await ctx.emit({
        type: "agent.revoked",
        accountId,
        agentId,
        reason,
        ...(method === undefined ? {} : { method }),
      });
    } catch (error) {
      failure ??= { error };
    }
  }
  if (failure) throw failure.error;
}

function toView(record: AgentRecord): AgentView {
  return {
    id: record.id,
    accountId: record.accountId,
    name: record.name,
    scopes: [...record.scopes],
    ref: record.ref,
    createdAt: record.createdAt,
    expiresAt: record.expiresAt,
    lastUsedAt: record.lastUsedAt,
    createdBySessionId: record.createdBySessionId,
    source: record.source,
    legacyDigest: record.digestAlgorithm === "sha256",
    revokedAt: record.revokedAt,
    revokeReason: record.revokeReason,
  };
}

function requireVisibleId(value: unknown, what: string): string {
  if (typeof value !== "string" || !VISIBLE_ID.test(value)) {
    throw new InvalidArgumentError(`${what} must be 1 to 128 visible ASCII characters`);
  }
  return value;
}

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === "object" && value !== null && !Array.isArray(value);

function requireBy(value: unknown): "principal" | "administrator" {
  if (value !== "principal" && value !== "administrator") {
    throw new InvalidArgumentError('by must be "principal" or "administrator"');
  }
  return value;
}

function boundedLimit(value: unknown, fallback: number, max: number): number {
  if (value === undefined) return fallback;
  if (typeof value !== "number" || !Number.isInteger(value) || value < 1 || value > max) {
    throw new InvalidArgumentError(`limit must be an integer from 1 to ${max}`);
  }
  return value;
}

export function createAgents(
  ctx: Context,
  sessions: Sessions,
  settings: AgentSettings,
): { agents: Agents; internals: AgentInternals } {
  const maybeStore = ctx.store.agents;
  if (!maybeStore) throw new NotConfiguredError("store.agents");
  const store: AgentStore = maybeStore;
  const { clock, hasher } = ctx;
  const allowedScopes = new Set(settings.allowedScopes);
  const stepUpMethods: StepUpMethod[] | undefined = settings.stepUpMethods;

  const keyedDigest = (token: string) => hasher.digest("agent-token", token);
  const isTokenShaped = (value: unknown): value is string =>
    isPrefixedToken(settings.prefix, value);
  const checkScopes = (value: unknown) => checkTokenScopes(value, allowedScopes);

  /**
   * The principal's session, with a fresh step-up by an allowed method unless `requireStepUp`
   * is off. Read through `sessions.requireStepUp`, so the step-up window and the method rules
   * are the ones of every other sensitive action.
   */
  async function principalSession(
    sessionToken: unknown,
  ): Promise<{ session: SessionView } | { status: "no_session" | "step_up_required" }> {
    if (typeof sessionToken !== "string") {
      throw new InvalidArgumentError("sessionToken must be a string");
    }
    if (!settings.requireStepUp) {
      const session = await sessions.validate(sessionToken);
      return session ? { session } : { status: "no_session" };
    }
    const checked = await sessions.requireStepUp(
      sessionToken,
      stepUpMethods ? { methods: stepUpMethods } : undefined,
    );
    return checked.ok ? { session: checked.session } : { status: checked.reason };
  }

  /**
   * Asks the `admit` policy, if any. A result that is not a boolean throws `TypeError`. A
   * missing or disabled account answers `account_disabled`.
   */
  async function admits(
    request: Omit<AgentAdmitRequest, "account">,
    accountId: string,
  ): Promise<boolean | "account_disabled"> {
    const account = await ctx.store.accounts.findById(accountId);
    if (!account || account.status !== "active") return "account_disabled";
    const hook = settings.admit;
    if (!hook) return true;
    const allowed: unknown = await hook({ ...request, account: toAccountView(account) });
    if (typeof allowed !== "boolean") throw new TypeError("agents.admit must return a boolean");
    return allowed;
  }

  /**
   * Records the event of a new agent. If the sink refuses it, the agent goes again and the call
   * throws `OperationRolledBackError`: no agent stands without its audit record. If the store
   * fails on that delete, its error goes up instead, and the agent stands (unusable after a
   * create: its token was never returned).
   */
  async function emitOrRollBack(
    record: AgentRecord,
    event: Parameters<Context["emit"]>[0],
  ): Promise<void> {
    try {
      await ctx.emit(event);
    } catch (error) {
      await store.delete(record.id, record.accountId);
      throw new OperationRolledBackError(record.accountId, { cause: error, hookFailed: false });
    }
  }

  async function reportStoreError(error: unknown, agentId: string) {
    try {
      await settings.onStoreError?.(error, { kind: "agent_last_used", agentId });
    } catch {
      // Dropped: the handler is a report channel, not a gate.
    }
  }

  type Checked =
    | { status: "valid"; record: AgentRecord; scopes: string[] }
    | { status: "refused"; reason: AgentRefusal };

  /** The checks of `validate`, without a write. */
  async function check(token: unknown): Promise<Checked> {
    if (!isTokenShaped(token)) return { status: "refused", reason: "malformed" };
    const keyed = await keyedDigest(token);
    // Read the legacy digest also when legacy digests are off, for the reason given at
    // `apiTokens.verify`: a second copy of the token must refuse it in either setting.
    const legacy = await legacyDigest(token);
    const matched = matchStoredToken(await store.findByDigests([keyed, legacy]), keyed, legacy);
    if (matched.status !== "match") return { status: "refused", reason: matched.status };
    const { record, accountStatus } = matched.lookup;
    return standing(record, accountStatus === "active");
  }

  /**
   * The refusals of a stored agent, in the order of `validate`. `validate` and the source check
   * of `jwt.verify` both apply them, so an operator setting ends both kinds of use alike.
   */
  function standing(record: AgentRecord, accountActive: boolean): Checked {
    if (record.digestAlgorithm === "sha256" && !settings.acceptLegacyDigests) {
      return { status: "refused", reason: "unknown" };
    }
    if (record.revokedAt !== null) return { status: "refused", reason: "revoked" };
    if (clock.now().getTime() >= record.expiresAt.getTime()) {
      return { status: "refused", reason: "expired" };
    }
    if (!accountActive) return { status: "refused", reason: "account_disabled" };
    // Fewer rights, never more: a scope the operator no longer allows is dropped.
    const scopes = record.scopes.filter((scope) => allowedScopes.has(scope));
    if (scopes.length === 0) return { status: "refused", reason: "no_allowed_scope" };
    return { status: "valid", record, scopes };
  }

  /** Writes `lastUsedAt` and `agent.used` once per interval, both best effort. */
  async function markUsed(record: AgentRecord): Promise<void> {
    const now = clock.now();
    const notAfter = addSeconds(now, -settings.lastUsedIntervalSeconds);
    if (record.lastUsedAt !== null && record.lastUsedAt.getTime() > notAfter.getTime()) return;
    let written: boolean;
    try {
      written = await store.markUsed(record.id, now, notAfter);
    } catch (error) {
      await reportStoreError(error, record.id);
      return;
    }
    if (!written) return;
    await emitBestEffort(
      ctx,
      { type: "agent.used", at: now, accountId: record.accountId, agentId: record.id },
      settings.onAuditError,
    );
  }

  function checkExpiryDays(value: unknown): number {
    if (
      typeof value !== "number" ||
      !Number.isInteger(value) ||
      value < 1 ||
      value > settings.maxExpiryDays
    ) {
      throw new InvalidArgumentError(
        `expiresInDays must be an integer from 1 to ${settings.maxExpiryDays}`,
      );
    }
    return value;
  }

  const agents: Agents = {
    async create(input) {
      if (!isRecord(input)) throw new InvalidArgumentError("create needs an input object");
      const name = checkTokenName(input.name);
      const scopes = checkScopes(input.scopes);
      const days = checkExpiryDays(input.expiresInDays);
      const ref = input.ref === undefined ? null : requireVisibleId(input.ref, "ref");
      const chosenId = input.id === undefined ? null : requireVisibleId(input.id, "id");
      const principal = await principalSession(input.sessionToken);
      if ("status" in principal) return { status: principal.status };
      const { session } = principal;
      const id = chosenId ?? randomId();
      const allowed = await admits(
        { operation: "create", agentId: id, scopes: [...scopes], ref },
        session.accountId,
      );
      if (allowed === "account_disabled") return { status: "account_disabled" };
      if (!allowed) return { status: "refused_by_policy" };

      const now = clock.now();
      const token = `${settings.prefix}${randomToken()}`;
      const record: AgentRecord = {
        id,
        accountId: session.accountId,
        name,
        scopes,
        ref,
        digest: await keyedDigest(token),
        digestAlgorithm: "hmac-sha256",
        source: "created",
        createdBySessionId: session.id,
        createdAt: now,
        expiresAt: addSeconds(now, days * DAY_SECONDS),
        lastUsedAt: null,
        revokedAt: null,
        revokeReason: null,
      };
      // The store checks the creating session again in the same atomic step as the insert: a
      // sign-out everywhere that ran after the check above revoked the session but could not
      // see the new agent (see `sessions.revokeAll` in the README).
      const inserted = await store.insert(record, {
        maxActive: settings.maxActivePerAccount,
        at: now,
      });
      if (inserted === "session_ended") return { status: "no_session" };
      if (inserted === "limit_reached") return { status: "limit_reached" };
      if (inserted === "account_inactive") return { status: "account_disabled" };
      if (inserted === "id_taken" && chosenId !== null) return { status: "id_taken" };
      // 128 random bits of id and 256 of token: a collision means a broken random source.
      if (inserted !== "inserted") throw new Error(`agent insert failed: ${inserted}`);
      await emitOrRollBack(record, {
        type: "agent.created",
        accountId: record.accountId,
        agentId: record.id,
        sessionId: session.id,
        scopes: [...scopes],
        method: session.stepUp?.method ?? "none",
      });
      return { status: "created", token, agent: toView(record) };
    },

    async validate(token) {
      const checked = await check(token);
      if (checked.status === "refused") return checked;
      const { record, scopes } = checked;
      await markUsed(record);
      return {
        status: "valid",
        principal: { accountId: record.accountId },
        agent: { id: record.id, name: record.name },
        scopes,
        ref: record.ref,
        expiresAt: record.expiresAt,
      };
    },

    async list(accountId, options) {
      requireId(accountId, "accountId");
      if (options !== undefined && !isRecord(options)) {
        throw new InvalidArgumentError("list options must be an object");
      }
      const includeEnded = options?.includeEnded ?? false;
      if (typeof includeEnded !== "boolean") {
        throw new InvalidArgumentError("includeEnded must be a boolean");
      }
      const limit = boundedLimit(options?.limit, settings.maxActivePerAccount, MAX_LIST_LIMIT);
      const rows = await store.listByAccount(accountId, { at: clock.now(), includeEnded, limit });
      return rows.map(toView);
    },

    async get(agentId) {
      requireId(agentId, "agentId");
      const record = await store.findById(agentId);
      return record ? toView(record) : null;
    },

    async revoke(input) {
      if (!isRecord(input))
        throw new InvalidArgumentError("revoke needs { accountId, agentId, by }");
      const accountId = requireId(input.accountId, "accountId");
      const agentId = requireId(input.agentId, "agentId");
      const by = requireBy(input.by);
      const reason = by === "principal" ? "revoked_by_principal" : "revoked_by_administrator";
      const revoked = await store.revoke(agentId, accountId, clock.now(), reason);
      // The event after the write: a refused event undoes no revocation.
      if (revoked)
        await ctx.emit({ type: "agent.revoked", accountId, agentId, reason, method: by });
      return revoked;
    },

    async revokeAll(accountId, options) {
      requireId(accountId, "accountId");
      const by = options?.by === undefined ? "administrator" : requireBy(options.by);
      const ids = await store.revokeAllForAccount(accountId, clock.now(), "revoked_all");
      await emitAgentsRevoked(ctx, accountId, ids, "revoked_all", by);
      return ids.length;
    },

    async rotateToken(input) {
      if (!isRecord(input)) {
        throw new InvalidArgumentError("rotateToken needs { sessionToken, agentId }");
      }
      const agentId = requireId(input.agentId, "agentId");
      const principal = await principalSession(input.sessionToken);
      if ("status" in principal) return { status: principal.status };
      const { session } = principal;
      const record = await store.findById(agentId);
      if (!record || record.accountId !== session.accountId) return { status: "not_found" };
      if (record.revokedAt !== null || clock.now().getTime() >= record.expiresAt.getTime()) {
        return { status: "ended" };
      }
      const allowed = await admits(
        { operation: "rotate", agentId, scopes: [...record.scopes], ref: record.ref },
        record.accountId,
      );
      if (allowed === "account_disabled") return { status: "account_disabled" };
      if (!allowed) return { status: "refused_by_policy" };

      const token = `${settings.prefix}${randomToken()}`;
      const next = { digest: await keyedDigest(token), digestAlgorithm: "hmac-sha256" as const };
      if (!(await store.replaceDigest(agentId, record.accountId, record.digest, next))) {
        return { status: "conflict" };
      }
      try {
        await ctx.emit({
          type: "agent.token_rotated",
          accountId: record.accountId,
          agentId,
          sessionId: session.id,
        });
      } catch (error) {
        // The old token comes back, compare-and-set on the new digest that nobody holds. If the
        // store fails here, its error goes up: the agent then has a token nobody holds, and a
        // new rotation gives it one.
        const previous: { digest: string; digestAlgorithm: AgentDigestAlgorithm } = {
          digest: record.digest,
          digestAlgorithm: record.digestAlgorithm,
        };
        if (await store.replaceDigest(agentId, record.accountId, next.digest, previous)) {
          throw new OperationRolledBackError(record.accountId, { cause: error, hookFailed: false });
        }
        // A concurrent rotation or revoke changed the agent after this write, so nothing was
        // rolled back: the old token stays dead, as does the token of this call. As for a
        // refused `agent.revoked`, the change stands and the sink's error goes up.
        throw error;
      }
      return { status: "rotated", token, agent: toView({ ...record, ...next }) };
    },

    async import(input) {
      if (!isRecord(input)) throw new InvalidArgumentError("import needs an input object");
      const id = requireVisibleId(input["id"], "id");
      const accountId = requireId(input["accountId"], "accountId");
      const name = checkTokenName(input["name"]);
      const scopes = checkScopes(input["scopes"]);
      const refInput = input["ref"];
      const ref =
        refInput === undefined || refInput === null ? null : requireVisibleId(refInput, "ref");
      const expiresAt = requireDate(input["expiresAt"], "expiresAt");
      const now = clock.now();
      const createdAt =
        input["createdAt"] === undefined ? now : requireDate(input["createdAt"], "createdAt");
      const lastUsedInput = input["lastUsedAt"];
      const lastUsedAt =
        lastUsedInput === undefined || lastUsedInput === null
          ? null
          : requireDate(lastUsedInput, "lastUsedAt");
      // As at `apiTokens.import`: a date in the future is a data error of the source system.
      if (createdAt.getTime() > now.getTime()) {
        throw new InvalidArgumentError("createdAt must not be in the future");
      }
      if (lastUsedAt !== null && lastUsedAt.getTime() > now.getTime()) {
        throw new InvalidArgumentError("lastUsedAt must not be in the future");
      }
      if (
        input["createdAt"] !== undefined &&
        lastUsedAt !== null &&
        lastUsedAt.getTime() < createdAt.getTime()
      ) {
        throw new InvalidArgumentError("lastUsedAt must not be before createdAt");
      }
      if (expiresAt.getTime() > addSeconds(now, settings.maxExpiryDays * DAY_SECONDS).getTime()) {
        throw new InvalidArgumentError(
          `expiresAt must be at most ${settings.maxExpiryDays} days from now (maxExpiryDays)`,
        );
      }
      const plaintext = input["token"];
      const sha256Digest = input["sha256Digest"];
      if ((plaintext !== undefined) === (sha256Digest !== undefined)) {
        throw new InvalidArgumentError("import needs exactly one of token and sha256Digest");
      }
      let digest: string;
      let digestAlgorithm: AgentDigestAlgorithm;
      // Every digest under which this token may be stored already (see `apiTokens.import`).
      let sameToken: string[];
      if (plaintext !== undefined) {
        if (!isTokenShaped(plaintext)) {
          throw new InvalidArgumentError("token does not have the configured format");
        }
        digest = await keyedDigest(plaintext);
        digestAlgorithm = "hmac-sha256";
        sameToken = [digest, await legacyDigest(plaintext)];
      } else {
        if (!settings.acceptLegacyDigests) {
          throw new NotConfiguredError("agents.acceptLegacyDigests");
        }
        const hex = typeof sha256Digest === "string" ? sha256Digest.toLowerCase() : "";
        if (!SHA256_HEX.test(hex)) {
          throw new InvalidArgumentError("sha256Digest must be 64 hex characters");
        }
        digest = hex;
        digestAlgorithm = "sha256";
        sameToken = [digest];
      }

      const account = await ctx.store.accounts.findById(accountId);
      if (!account) return { status: "no_account" };
      if (account.status !== "active") return { status: "account_disabled" };
      /**
       * What the store holds of this agent already. The id and the token must agree: the same
       * token under another id or account is `digest_taken`, the id with another token or
       * account (for example after a rotation) is `id_taken`. A revoked agent stays revoked.
       */
      const settle = async (): Promise<ImportAgentResult | null> => {
        const byDigest = (await store.findByDigests(sameToken)).filter(({ record }) =>
          sameToken.includes(record.digest),
        );
        if (byDigest.some(({ record }) => record.id !== id || record.accountId !== accountId)) {
          return { status: "digest_taken" };
        }
        const byId = await store.findById(id);
        if (!byId) return null;
        if (byId.accountId !== accountId || !sameToken.includes(byId.digest)) {
          return { status: "id_taken" };
        }
        if (byId.revokedAt !== null) return { status: "revoked" };
        return { status: "already_imported", agent: toView(byId) };
      };
      const before = await settle();
      if (before) return before;
      if (expiresAt.getTime() <= now.getTime()) return { status: "expired" };
      const record: AgentRecord = {
        id,
        accountId,
        name,
        scopes,
        ref,
        digest,
        digestAlgorithm,
        source: "import",
        createdBySessionId: null,
        createdAt,
        expiresAt,
        lastUsedAt,
        revokedAt: null,
        revokeReason: null,
      };
      const inserted = await store.insert(record, {
        maxActive: settings.maxActivePerAccount,
        at: now,
      });
      if (inserted === "limit_reached") return { status: "limit_reached" };
      if (inserted === "account_inactive") return { status: "account_disabled" };
      // An import names no creating session, so the store has no session to check.
      if (inserted === "session_ended") throw new Error("agent import: unexpected session_ended");
      if (inserted !== "inserted") return (await settle()) ?? { status: inserted };
      await emitOrRollBack(record, {
        type: "agent.imported",
        accountId,
        agentId: id,
        scopes: [...scopes],
        method: digestAlgorithm,
      });
      return { status: "imported", agent: toView(record) };
    },

    async purge(input) {
      if (input !== undefined && !isRecord(input)) {
        throw new InvalidArgumentError("purge options must be an object");
      }
      const limit = boundedLimit(input?.limit, DEFAULT_PURGE_LIMIT, MAX_PURGE_LIMIT);
      const before = addSeconds(clock.now(), -settings.retentionDays * DAY_SECONDS);
      return { deleted: await store.purge({ before, limit }) };
    },
  };

  const internals: AgentInternals = {
    async load(token) {
      const checked = await check(token);
      if (checked.status === "refused") return null;
      await markUsed(checked.record);
      return { record: checked.record, scopes: checked.scopes };
    },
    async loadById(agentId) {
      const record = await store.findById(agentId);
      if (!record) return null;
      const account = await ctx.store.accounts.findById(record.accountId);
      return standing(record, account?.status === "active").status === "valid" ? record : null;
    },
    async tokenBinding(record) {
      // Keyed, so the claim reveals nothing about the digest, also for an imported unkeyed one.
      // 128 bits tell two tokens of one agent apart; the JWT signature protects the value.
      const binding = await hasher.digest("agent-jwt-binding", record.digest);
      return binding.slice(0, 32);
    },
  };

  return { agents, internals };
}
