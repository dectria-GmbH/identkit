import { describe, expect, it } from "vitest";
import { InvitationHookError, type InvitationAcceptedEvent } from "../src/index.js";
import { emailFirstPolicy, tracingStore } from "./helpers.js";
import {
  hookedInvitationStore,
  invitationSetup,
  newAddress,
  withWrongSecret,
} from "./invitation-helpers.js";

const DAY = 86_400;

/** Store calls that read: every other call writes. */
const isRead = (call: string) => /\.(find|list|get)/.test(call);

describe("invitations: accept for a new address", () => {
  it("accept creates the account and signs in without a step-up", async () => {
    const t = invitationSetup();
    const { invitation, token, email } = await t.invite();
    const result = await t.ik.invitations.accept({ token });
    expect(result).toMatchObject({
      status: "signed_in",
      accountCreated: true,
      account: { email },
      invitation: { id: invitation.id, status: "accepted" },
    });
    if (result.status !== "signed_in") throw new Error(result.status);
    expect(t.audit.ofType("account.created")).toEqual([
      expect.objectContaining({ accountId: result.account.id, reason: "invitation" }),
    ]);
    expect(t.audit.ofType("invitation.accepted")).toEqual([
      expect.objectContaining({
        invitationId: invitation.id,
        accountId: result.account.id,
        method: "invitation_link",
      }),
    ]);
    expect(await t.ik.sessions.requireStepUp(result.token)).toEqual({
      ok: false,
      reason: "step_up_required",
    });
  });

  it("an invitation token works once", async () => {
    const t = invitationSetup();
    const { token } = await t.invite();
    expect(await t.ik.invitations.accept({ token })).toMatchObject({ status: "signed_in" });
    expect(await t.ik.invitations.accept({ token })).toEqual({
      status: "failed",
      reason: "invalid",
    });
    expect(t.audit.ofType("invitation.accept_failed")).toEqual([
      expect.objectContaining({ reason: "not_open" }),
    ]);
  });

  it(
    "concurrent accepts of one invitation yield one account, one invitation.accepted and " +
      "one onAccepted call",
    async () => {
      const calls: InvitationAcceptedEvent[] = [];
      const { store, hooks } = hookedInvitationStore();
      const t = invitationSetup({
        store,
        invitations: { onAccepted: (event) => void calls.push(event) },
      });
      const { token } = await t.invite();
      hooks.insertBarrier = 3;
      const results = await Promise.all([
        t.ik.invitations.accept({ token }),
        t.ik.invitations.accept({ token }),
        t.ik.invitations.accept({ token }),
      ]);
      // All three read the address before any insert; two find the invitation accepted.
      expect(results.map((r) => r.status).toSorted()).toEqual(["failed", "failed", "signed_in"]);
      expect(t.audit.ofType("account.created")).toHaveLength(1);
      expect(t.audit.ofType("invitation.accepted")).toHaveLength(1);
      expect(calls).toHaveLength(1);
    },
  );

  it("an invitation accepts one second before its end and not at its end", async () => {
    const t = invitationSetup();
    const late = await t.invite();
    const expired = await t.invite();
    t.clock.advanceSeconds(7 * DAY - 1);
    expect(await t.ik.invitations.accept({ token: late.token })).toMatchObject({
      status: "signed_in",
    });
    t.clock.advanceSeconds(1);
    expect(await t.ik.invitations.accept({ token: expired.token })).toEqual({
      status: "failed",
      reason: "expired",
    });
  });

  it("accept: an expired invitation with a wrong secret answers invalid, not expired", async () => {
    const t = invitationSetup();
    const { token } = await t.invite();
    t.clock.advanceSeconds(8 * DAY);
    expect(await t.ik.invitations.accept({ token: withWrongSecret(token) })).toEqual({
      status: "failed",
      reason: "invalid",
    });
    expect(t.audit.ofType("invitation.accept_failed")).toEqual([
      expect.objectContaining({ reason: "wrong_token" }),
    ]);
  });

  it("an invitation digest copied to another invitation does not verify", async () => {
    const t = invitationSetup();
    const a = await t.invite();
    const b = await t.invite();
    const store = t.store.invitations;
    const rowA = await store?.findById(a.invitation.id);
    const rowB = await store?.findById(b.invitation.id);
    if (!store || !rowA || !rowB) throw new Error("rows missing");
    // B now carries A's digest; A's secret under B's id must not verify.
    expect(await store.replaceToken(rowB.id, rowB.tokenDigest, rowA)).toBe(true);
    const [, secretA] = a.token.split(".");
    expect(await t.ik.invitations.accept({ token: `${rowB.id}.${secretA}` })).toEqual({
      status: "failed",
      reason: "invalid",
    });
    expect(await t.ik.invitations.get(rowB.id)).toMatchObject({ status: "open" });
  });

  it("accepting A leaves B open", async () => {
    const t = invitationSetup();
    const email = newAddress();
    const a = await t.invite(email, { ref: "team-a" });
    const b = await t.invite(email, { ref: "team-b" });
    expect(await t.ik.invitations.accept({ token: a.token })).toMatchObject({
      status: "signed_in",
    });
    expect(await t.ik.invitations.get(b.invitation.id)).toMatchObject({ status: "open" });
  });

  it("without email_otp, accept creates the account and gives no session", async () => {
    const t = invitationSetup();
    t.policy.current = { ...t.policy.current, signInMethods: ["passkey"] };
    const { token, email } = await t.invite();
    const result = await t.ik.invitations.accept({ token });
    expect(result).toMatchObject({ status: "accepted", account: { email } });
    expect(result).not.toHaveProperty("token");
  });

  it("an invitation whose hook grants a privileged role yields enrolment_required", async () => {
    const t = invitationSetup({
      invitations: {
        onAccepted: ({ account }) => {
          t.privileged.add(account.email);
        },
      },
    });
    const { token } = await t.invite();
    expect(await t.ik.invitations.accept({ token })).toMatchObject({
      status: "second_factor_unavailable",
      reason: "enrolment_required",
    });
  });

  it(
    "a throwing onAccepted throws InvitationHookError and gives no session; " +
      "invitations.get shows accepted",
    async () => {
      const t = invitationSetup({
        invitations: { onAccepted: () => Promise.reject(new Error("grant failed")) },
      });
      const { invitation, token } = await t.invite();
      const error = await t.ik.invitations.accept({ token }).catch((e: unknown) => e);
      expect(error).toBeInstanceOf(InvitationHookError);
      expect(error).toMatchObject({ code: "invitation_hook_failed", invitationId: invitation.id });
      expect(await t.ik.invitations.get(invitation.id)).toMatchObject({ status: "accepted" });
      expect(t.audit.ofType("session.created")).toHaveLength(0);
      expect(t.audit.ofType("invitation.accepted")).toHaveLength(1);
    },
  );

  it("a throwing policy read after the insert keeps the accept event and hook call", async () => {
    const hookCalls: InvitationAcceptedEvent[] = [];
    const t = invitationSetup({
      invitations: { onAccepted: (event) => void hookCalls.push(event) },
    });
    const { invitation, token } = await t.invite();
    // The policy is read only after the insert; an invalid one makes the read throw.
    t.policy.current = null as never;
    await expect(t.ik.invitations.accept({ token })).rejects.toThrow();
    expect(t.audit.ofType("invitation.accepted")).toHaveLength(1);
    expect(hookCalls).toHaveLength(1);
    expect(await t.ik.invitations.get(invitation.id)).toMatchObject({ status: "accepted" });
    t.policy.current = emailFirstPolicy;
    expect(await t.ik.invitations.accept({ token })).toEqual({
      status: "failed",
      reason: "invalid",
    });
    expect(hookCalls).toHaveLength(1);
  });

  it("malformed and unknown tokens answer invalid", async () => {
    const t = invitationSetup();
    const { token } = await t.invite();
    const unknown = `${"B".repeat(22)}.${token.split(".")[1] ?? ""}`;
    for (const value of ["", "x.y", unknown, `${token}x`]) {
      expect(await t.ik.invitations.accept({ token: value })).toEqual({
        status: "failed",
        reason: "invalid",
      });
    }
    expect(t.audit.ofType("invitation.accept_failed").map((e) => e.reason)).toEqual([
      "malformed_token",
      "malformed_token",
      "unknown",
      "malformed_token",
    ]);
  });
});

describe("invitations: accept for an existing account", () => {
  const existing = { invitations: { existingAccounts: "sign_in_required" as const } };

  it(
    "accept for an existing account writes nothing, calls no hook and answers " +
      "sign_in_required without an id; acceptForSession with the same token then accepts it",
    async () => {
      const { store, calls } = tracingStore();
      const hookCalls: InvitationAcceptedEvent[] = [];
      const t = invitationSetup({
        store,
        invitations: { ...existing.invitations, onAccepted: (e) => void hookCalls.push(e) },
      });
      const email = newAddress();
      const session = await t.signIn(email);
      const { invitation, token } = await t.invite(email);
      calls.length = 0;
      const events = t.audit.events.length;
      expect(await t.ik.invitations.accept({ token })).toEqual({ status: "sign_in_required" });
      expect(calls.filter((call) => !isRead(call))).toEqual([]);
      expect(t.audit.events).toHaveLength(events);
      expect(hookCalls).toHaveLength(0);

      const accepted = await t.ik.invitations.acceptForSession({
        sessionToken: session.token,
        token,
      });
      expect(accepted).toMatchObject({
        status: "accepted",
        invitation: { id: invitation.id, acceptedAccountId: session.account.id },
      });
      expect(t.audit.ofType("invitation.accepted")).toEqual([
        expect.objectContaining({ method: "session", accountId: session.account.id }),
      ]);
      expect(hookCalls).toEqual([expect.objectContaining({ accountCreated: false })]);
    },
  );

  it("accept for an existing account gives no session token", async () => {
    const t = invitationSetup(existing);
    const email = newAddress();
    await t.signIn(email);
    const sessions = t.audit.ofType("session.created").length;
    const { token } = await t.invite(email);
    const result = await t.ik.invitations.accept({ token });
    expect(result).not.toHaveProperty("token");
    expect(t.audit.ofType("session.created")).toHaveLength(sessions);
  });

  it("accept for a disabled account answers failed and ends the invitation", async () => {
    const t = invitationSetup(existing);
    const email = newAddress();
    const { account } = await t.signIn(email);
    const { invitation, token } = await t.invite(email);
    await t.ik.accounts.disable(account.id);
    expect(await t.ik.invitations.accept({ token })).toEqual({
      status: "failed",
      reason: "invalid",
    });
    expect(await t.ik.invitations.get(invitation.id)).toMatchObject({
      status: "ended",
      endReason: "account_disabled",
    });
  });

  it(
    "acceptForSession with a disabled account answers no_session and leaves the " +
      "invitation open",
    async () => {
      const t = invitationSetup(existing);
      const email = newAddress();
      const session = await t.signIn(email);
      const { invitation, token } = await t.invite(email);
      await t.ik.accounts.disable(session.account.id);
      expect(
        await t.ik.invitations.acceptForSession({ sessionToken: session.token, token }),
      ).toEqual({ status: "no_session" });
      expect(await t.ik.invitations.get(invitation.id)).toMatchObject({ status: "open" });
    },
  );

  it(
    "a disable between the session load and the compare-and-set leaves the invitation " +
      "open and answers no_session",
    async () => {
      const { store, hooks } = hookedInvitationStore();
      const t = invitationSetup({ ...existing, store });
      const email = newAddress();
      const session = await t.signIn(email);
      const { invitation, token } = await t.invite(email);
      hooks.beforeAccept = async () => {
        await store.accounts.setStatus(session.account.id, "disabled");
      };
      expect(
        await t.ik.invitations.acceptForSession({ sessionToken: session.token, token }),
      ).toEqual({ status: "no_session" });
      expect(await t.ik.invitations.get(invitation.id)).toMatchObject({ status: "open" });
      expect(t.audit.ofType("invitation.accepted")).toHaveLength(0);
    },
  );

  it("acceptForSession that loses to a revoke answers invalid with a not_open event", async () => {
    const { store, hooks } = hookedInvitationStore();
    const t = invitationSetup({ ...existing, store });
    const email = newAddress();
    const session = await t.signIn(email);
    const { invitation, token } = await t.invite(email);
    hooks.beforeAccept = async () => {
      await t.ik.invitations.revoke(invitation.id);
    };
    expect(await t.ik.invitations.acceptForSession({ sessionToken: session.token, token })).toEqual(
      { status: "failed", reason: "invalid" },
    );
    expect(t.audit.ofType("invitation.accept_failed")).toEqual([
      expect.objectContaining({ invitationId: invitation.id, reason: "not_open" }),
    ]);
    expect(t.audit.ofType("invitation.accepted")).toHaveLength(0);
  });

  it("acceptForSession refuses an invitation for another address", async () => {
    const t = invitationSetup(existing);
    const session = await t.signIn(newAddress());
    const { invitation, token } = await t.invite();
    expect(await t.ik.invitations.acceptForSession({ sessionToken: session.token, token })).toEqual(
      { status: "failed", reason: "invalid" },
    );
    expect(t.audit.ofType("invitation.accept_failed")).toEqual([
      expect.objectContaining({ invitationId: invitation.id, reason: "address_mismatch" }),
    ]);
    expect(await t.ik.invitations.get(invitation.id)).toMatchObject({ status: "open" });
  });

  it(
    "acceptForSession with the right id and no token or a wrong token accepts nothing, " +
      "calls no hook and writes nothing",
    async () => {
      const { store, calls } = tracingStore();
      const hookCalls: InvitationAcceptedEvent[] = [];
      const t = invitationSetup({
        store,
        invitations: { ...existing.invitations, onAccepted: (e) => void hookCalls.push(e) },
      });
      const email = newAddress();
      const session = await t.signIn(email);
      const { invitation, token } = await t.invite(email);
      calls.length = 0;
      for (const value of [invitation.id, "", withWrongSecret(token)]) {
        expect(
          await t.ik.invitations.acceptForSession({ sessionToken: session.token, token: value }),
        ).toEqual({ status: "failed", reason: "invalid" });
      }
      expect(calls.filter((call) => !isRead(call) && !call.startsWith("sessions."))).toEqual([]);
      expect(hookCalls).toHaveLength(0);
      expect(await t.ik.invitations.get(invitation.id)).toMatchObject({ status: "open" });
    },
  );

  it(
    "a second acceptForSession of the same account with the same token answers accepted " +
      "and emits no second event",
    async () => {
      const t = invitationSetup(existing);
      const email = newAddress();
      const session = await t.signIn(email);
      const { token } = await t.invite(email);
      const input = { sessionToken: session.token, token };
      const first = await t.ik.invitations.acceptForSession(input);
      expect(first.status).toBe("accepted");
      expect(await t.ik.invitations.acceptForSession(input)).toEqual(first);
      expect(t.audit.ofType("invitation.accepted")).toHaveLength(1);
    },
  );

  it(
    "acceptForSession of an expired invitation with a wrong secret answers invalid, not " +
      "expired",
    async () => {
      const t = invitationSetup(existing);
      const email = newAddress();
      const session = await t.signIn(email);
      const { token } = await t.invite(email);
      t.clock.advanceSeconds(8 * DAY);
      const sessionToken = (await t.signIn(email)).token;
      expect(
        await t.ik.invitations.acceptForSession({ sessionToken, token: withWrongSecret(token) }),
      ).toEqual({ status: "failed", reason: "invalid" });
      expect(await t.ik.invitations.acceptForSession({ sessionToken, token })).toEqual({
        status: "failed",
        reason: "expired",
      });
      expect(session.token).not.toBe(sessionToken);
    },
  );

  it("acceptForSession without a valid session answers no_session", async () => {
    const t = invitationSetup(existing);
    const { token } = await t.invite();
    expect(await t.ik.invitations.acceptForSession({ sessionToken: "nope", token })).toEqual({
      status: "no_session",
    });
  });

  it("a throwing onAccepted still leaves one invitation.accepted event", async () => {
    const t = invitationSetup({
      invitations: {
        ...existing.invitations,
        onAccepted: () => {
          throw new Error("grant failed");
        },
      },
    });
    const email = newAddress();
    const session = await t.signIn(email);
    const { invitation, token } = await t.invite(email);
    await expect(
      t.ik.invitations.acceptForSession({ sessionToken: session.token, token }),
    ).rejects.toThrow(InvitationHookError);
    expect(t.audit.ofType("invitation.accepted")).toHaveLength(1);
    expect(await t.ik.invitations.get(invitation.id)).toMatchObject({ status: "accepted" });
  });
});
