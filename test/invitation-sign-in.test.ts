import { describe, expect, it } from "vitest";
import type { InvitationAcceptedEvent, SignInPolicy } from "../src/index.js";
import { emailFirstPolicy, testConfig, tracingStore, CLIENT } from "./helpers.js";
import { hookedInvitationStore, invitationSetup, newAddress } from "./invitation-helpers.js";

const DAY = 86_400;
const knownPolicy: SignInPolicy = { ...emailFirstPolicy, signInMailRecipients: "known" };
const invitedOnly: SignInPolicy = { ...emailFirstPolicy, createAccountOnFirstSignIn: false };

/** The answer without its random parts. */
function shape(result: Record<string, unknown>) {
  return { keys: Object.keys(result).toSorted(), status: result["status"] };
}

/**
 * Five address kinds: active, disabled, unknown, invited without an account, and disabled with
 * an open invitation. Then the policy `known` and a passed cooldown.
 */
async function addressKinds(t: ReturnType<typeof invitationSetup>) {
  const active = newAddress();
  const disabled = newAddress();
  const disabledInvited = newAddress();
  const invited = newAddress();
  await t.signIn(active);
  for (const email of [disabled, disabledInvited]) {
    const { account } = await t.signIn(email);
    await t.ik.accounts.disable(account.id);
  }
  await t.invite(invited);
  await t.invite(disabledInvited);
  t.policy.current = knownPolicy;
  t.clock.advanceSeconds(testConfig.emailOtp.resendCooldownSeconds);
  return { active, disabled, unknown: newAddress(), invited, disabledInvited };
}

const withExisting = { invitations: { existingAccounts: "sign_in_required" as const } };

describe("invitations and the recipient policy known", () => {
  it(
    "known recipients: an active, a disabled, an unknown and an invited address get the " +
      "same answer shape",
    async () => {
      const t = invitationSetup(withExisting);
      const kinds = await addressKinds(t);
      const mails = t.mail.sent.length;
      const answers = [];
      for (const email of Object.values(kinds)) {
        answers.push(shape(await t.ik.emailSignIn.requestCode({ email, clientKey: CLIENT })));
      }
      for (const answer of answers) expect(answer).toEqual(answers[0]);
      expect(answers[0]?.status).toBe("sent");
      expect(t.mail.sent.slice(mails).map((m) => m.to)).toEqual([kinds.active, kinds.invited]);
    },
  );

  it("known recipients: five address kinds run the same store calls", async () => {
    const { store, calls } = tracingStore();
    const t = invitationSetup({ ...withExisting, store });
    const kinds = await addressKinds(t);
    const traces = [];
    for (const email of Object.values(kinds)) {
      calls.length = 0;
      await t.ik.emailSignIn.requestCode({ email, clientKey: "198.51.100.1" });
      traces.push([...calls]);
    }
    expect(traces[0]).toEqual([
      "windowCounts.reserve",
      "throttle.peek",
      "windowCounts.get",
      "otp.claimSendSlot",
      "accounts.findByEmail",
      "invitations.listOpenByAddress",
      "otp.supersedeOpen",
      "otp.insert",
    ]);
    for (const trace of traces) expect(trace).toEqual(traces[0]);
  });

  it("an expired invitation does not make an address eligible", async () => {
    const t = invitationSetup({ policy: knownPolicy });
    const { email } = await t.invite();
    t.clock.advanceSeconds(7 * DAY);
    await t.ik.emailSignIn.requestCode({ email, clientKey: CLIENT });
    expect(t.mail.sent).toHaveLength(0);
    expect(t.audit.ofType("otp.send_refused")).toEqual([
      expect.objectContaining({ reason: "not_eligible" }),
    ]);
  });
});

describe("first e-mail sign-in of an invited address", () => {
  it(
    "without createAccountOnFirstSignIn, an invited address gets an account, an uninvited " +
      "one none",
    async () => {
      const t = invitationSetup({ policy: invitedOnly });
      const { email } = await t.invite();
      const signedIn = await t.signIn(email);
      expect(signedIn).toMatchObject({ status: "signed_in", accountCreated: true });
      expect(t.audit.ofType("account.created")).toEqual([
        expect.objectContaining({ accountId: signedIn.account.id, reason: "invitation" }),
      ]);
      const other = newAddress();
      const { flowId, code } = await t.codeFor(other);
      expect(await t.ik.emailSignIn.verifyCode({ flowId, code })).toEqual({
        status: "failed",
        reason: "invalid",
      });
      expect(await t.store.accounts.findByEmail(other)).toBeNull();
    },
  );

  it("an expired invitation creates no account at the first sign-in", async () => {
    const t = invitationSetup({ policy: invitedOnly });
    const { email } = await t.invite();
    t.clock.advanceSeconds(7 * DAY - 60);
    const { flowId, code } = await t.codeFor(email);
    // The code is still valid; the invitation is not.
    t.clock.advanceSeconds(60);
    expect(await t.ik.emailSignIn.verifyCode({ flowId, code })).toEqual({
      status: "failed",
      reason: "invalid",
    });
    expect(await t.store.accounts.findByEmail(email)).toBeNull();
  });

  it("a first code sign-in accepts no invitation and calls no hook", async () => {
    const hookCalls: InvitationAcceptedEvent[] = [];
    const t = invitationSetup({
      policy: invitedOnly,
      invitations: { onAccepted: (event) => void hookCalls.push(event) },
    });
    const a = await t.invite(newAddress(), { ref: "team-a" });
    const b = await t.invite(a.email, { ref: "team-b" });
    await t.signIn(a.email);
    for (const { invitation } of [a, b]) {
      expect(await t.ik.invitations.get(invitation.id)).toMatchObject({ status: "open" });
    }
    expect(hookCalls).toHaveLength(0);
    expect(t.audit.ofType("invitation.accepted")).toHaveLength(0);
    // The person accepts each invitation with its own token.
    expect(await t.ik.invitations.accept({ token: a.token })).toEqual({
      status: "sign_in_required",
    });
  });

  it(
    "a code sign-in and an accept at the same time create one account; the accept answers " +
      "signed_in or sign_in_required, never two accounts",
    async () => {
      for (const order of ["code first", "accept first"]) {
        const { store, hooks } = hookedInvitationStore();
        const t = invitationSetup({ store, policy: invitedOnly });
        const { email, token } = await t.invite();
        const { flowId, code } = await t.codeFor(email);
        // Both calls read the address before either inserts.
        hooks.insertBarrier = 2;
        const signIn = () => t.ik.emailSignIn.verifyCode({ flowId, code });
        const accept = () => t.ik.invitations.accept({ token });
        const [signedIn, accepted] =
          order === "code first"
            ? await Promise.all([signIn(), accept()])
            : (await Promise.all([accept(), signIn()])).toReversed();
        expect(signedIn).toMatchObject({ status: "signed_in" });
        expect(["signed_in", "sign_in_required"]).toContain(accepted?.status);
        expect(t.audit.ofType("account.created")).toHaveLength(1);
        const account = await t.store.accounts.findByEmail(email);
        expect(signedIn).toMatchObject({ account: { id: account?.id } });
      }
    },
  );
});
