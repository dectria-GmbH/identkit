import { randomBytes } from "node:crypto";
import { createMemoryStore } from "../src/index.js";
import type { IdentkitStore } from "../src/storage/types.js";
import { setup, type SetupOptions } from "./helpers.js";

/** A fresh address per call, so tests do not share invitation slots. */
export const newAddress = () => `invitee-${randomBytes(4).toString("hex")}@example.org`;

/** `setup` with invitations on (default options unless given), plus helpers. */
export function invitationSetup(options: SetupOptions = {}) {
  const t = setup({ invitations: {}, ...options });

  /** Creates an invitation and returns it with the token of its mail. */
  async function invite(
    email = newAddress(),
    input: { displayName?: string; ref?: string; limitKey?: string } = {},
  ) {
    const created = await t.ik.invitations.create({ email, ...input });
    if (created.status !== "created") throw new Error(`not created: ${created.status}`);
    const sent = t.mail.invitations.at(-1);
    if (!sent || sent.invitation.id !== created.invitation.id) throw new Error("no mail");
    return { invitation: created.invitation, token: sent.token, email };
  }

  return { ...t, invite };
}

/**
 * A memory store with test hooks. `invitations.accept` runs `beforeAccept` first, once, and
 * `invitations.replaceToken` runs `beforeReplaceToken` first, once.
 * With `rivalOnInsert`, every `invitations.insert` meets an open rival for its address and ref,
 * which ends before the call returns.
 * `insertInvitedAccount` waits until `insertBarrier` calls arrived, so concurrent accepts all
 * read the address before any of them inserts.
 */
export function hookedInvitationStore() {
  const inner = createMemoryStore();
  const invitations = inner.invitations;
  if (!invitations) throw new Error("memory store has no invitations");
  const hooks: {
    beforeAccept: (() => Promise<void>) | null;
    beforeReplaceToken: (() => Promise<void>) | null;
    insertBarrier: number;
    rivalOnInsert: boolean;
  } = { beforeAccept: null, beforeReplaceToken: null, insertBarrier: 0, rivalOnInsert: false };
  const waiting: (() => void)[] = [];
  const store: IdentkitStore = {
    ...inner,
    invitations: {
      ...invitations,
      accept: async (...args) => {
        const hook = hooks.beforeAccept;
        hooks.beforeAccept = null;
        if (hook) await hook();
        return invitations.accept(...args);
      },
      insert: async (record, now) => {
        if (!hooks.rivalOnInsert) return invitations.insert(record, now);
        const rival = { ...record, id: `${record.id}-rival`, tokenDigest: "rival" };
        await invitations.insert(rival, now);
        const result = await invitations.insert(record, now);
        await invitations.end(rival.id, now, "revoked");
        return result;
      },
      replaceToken: async (...args) => {
        const hook = hooks.beforeReplaceToken;
        hooks.beforeReplaceToken = null;
        if (hook) await hook();
        return invitations.replaceToken(...args);
      },
      insertInvitedAccount: async (...args) => {
        if (hooks.insertBarrier > 0) {
          const arrived = new Promise<void>((resolve) => waiting.push(resolve));
          if (waiting.length >= hooks.insertBarrier) {
            hooks.insertBarrier = 0;
            for (const release of waiting.splice(0)) release();
          }
          await arrived;
        }
        return invitations.insertInvitedAccount(...args);
      },
    },
  };
  return { store, hooks };
}

/** Replaces the secret of a token with another valid-looking one. */
export function withWrongSecret(token: string): string {
  const [id] = token.split(".");
  return `${id}.${"A".repeat(43)}`;
}
