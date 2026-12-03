import { describe, expect, it, vi } from "vitest";
import type { SignInPolicy } from "../src/index.js";
import { CLIENT, emailFirstPolicy, mfaPolicy, setup, STEP, testConfig } from "./helpers.js";
import { invitationSetup } from "./invitation-helpers.js";
import { googleClaims, oidcPolicy, oidcSetup } from "./oidc-helpers.js";

const ADMIN = "admin@example.org";

const asPolicy = (policy: SignInPolicy): SignInPolicy => ({
  ...policy,
  privilegedSecondFactor: "as_policy",
});

describe("policy privilegedSecondFactor", () => {
  it("as_policy: a privileged account without a factor signs in with the e-mail code", async () => {
    const t = setup({ policy: asPolicy(emailFirstPolicy), privilegedEmails: [ADMIN] });
    const hook = vi.spyOn(t.privileged, "has");
    const { flowId, code } = await t.codeFor(ADMIN);
    expect(await t.ik.emailSignIn.verifyCode({ flowId, code })).toMatchObject({
      status: "signed_in",
      account: { email: ADMIN },
    });
    // The hook's answer would change nothing, so it is not asked.
    expect(hook).not.toHaveBeenCalled();
  });

  it("as_policy: a privileged account with a factor follows secondFactor", async () => {
    const t = setup({ policy: asPolicy(emailFirstPolicy), privilegedEmails: [ADMIN] });
    const first = await t.signIn(ADMIN);
    await t.enrolTotp(first.token);

    t.clock.advanceSeconds(STEP);
    // secondFactor none: the code alone, although the account is privileged and has TOTP.
    expect((await t.signIn(ADMIN)).status).toBe("signed_in");

    t.policy.current = asPolicy(mfaPolicy);
    t.clock.advanceSeconds(testConfig.emailOtp.resendCooldownSeconds);
    const { flowId, code } = await t.codeFor(ADMIN);
    const pending = await t.ik.emailSignIn.verifyCode({ flowId, code });
    expect(pending).toMatchObject({ status: "second_factor_required", methods: ["totp"] });

    // secondFactorMethods applies too: a factor it does not allow gives no session.
    t.policy.current = { ...asPolicy(mfaPolicy), secondFactorMethods: ["passkey"] };
    t.clock.advanceSeconds(testConfig.emailOtp.resendCooldownSeconds);
    const again = await t.codeFor(ADMIN);
    expect(await t.ik.emailSignIn.verifyCode(again)).toEqual({
      status: "second_factor_unavailable",
      reason: "method_not_allowed",
    });
  });

  it("required, and no value: a privileged account needs a second factor", async () => {
    for (const policy of [
      emailFirstPolicy,
      { ...emailFirstPolicy, privilegedSecondFactor: "required" as const },
    ]) {
      const t = setup({ policy, privilegedEmails: [ADMIN] });
      const { flowId, code } = await t.codeFor(ADMIN);
      expect(await t.ik.emailSignIn.verifyCode({ flowId, code })).toEqual({
        status: "second_factor_unavailable",
        reason: "enrolment_required",
      });
    }
  });

  it("a malformed value is never weaker: a privileged account still needs a factor", async () => {
    for (const value of ["As_Policy", "AS_POLICY", true, null, 0, "none"]) {
      const t = setup({ policy: emailFirstPolicy, privilegedEmails: [ADMIN] });
      const { flowId, code } = await t.codeFor(ADMIN);
      t.policy.current = { ...emailFirstPolicy, privilegedSecondFactor: value } as never;
      const result = await t.ik.emailSignIn.verifyCode({ flowId, code }).catch((e: unknown) => e);
      expect(result, String(value)).not.toMatchObject({ status: "signed_in" });
    }
  });

  it("the value is read per call from a policy function", async () => {
    const t = setup({ policy: emailFirstPolicy, privilegedEmails: [ADMIN] });
    const first = await t.codeFor(ADMIN);
    t.policy.current = asPolicy(emailFirstPolicy);
    expect((await t.ik.emailSignIn.verifyCode(first)).status).toBe("signed_in");
    t.policy.current = emailFirstPolicy;
    t.clock.advanceSeconds(testConfig.emailOtp.resendCooldownSeconds);
    const second = await t.codeFor(ADMIN);
    expect((await t.ik.emailSignIn.verifyCode(second)).status).toBe("second_factor_unavailable");
  });

  it("as_policy applies to a sign-in link", async () => {
    const t = setup({
      policy: asPolicy(emailFirstPolicy),
      privilegedEmails: [ADMIN],
      signInLinks: {},
    });
    const requested = await t.ik.emailSignIn.requestLink({ email: ADMIN, clientKey: CLIENT });
    expect(requested.status).toBe("sent");
    const token = t.mail.links.at(-1)?.token ?? "";
    expect(await t.ik.emailSignIn.redeemLink({ token })).toMatchObject({ status: "signed_in" });
  });

  it("as_policy applies to an invitation accept whose hook grants a privileged role", async () => {
    const t = invitationSetup({
      policy: asPolicy(emailFirstPolicy),
      invitations: {
        onAccepted: ({ account }) => {
          t.privileged.add(account.email);
        },
      },
    });
    const { token } = await t.invite();
    expect(await t.ik.invitations.accept({ token })).toMatchObject({
      status: "signed_in",
      accountCreated: true,
    });
  });

  it("as_policy applies to a sign-in through an external provider", async () => {
    const t = await oidcSetup({ policy: asPolicy(oidcPolicy), privilegedEmails: [ADMIN] });
    expect(await t.signInWith("google", googleClaims(ADMIN))).toMatchObject({
      status: "signed_in",
      account: { email: ADMIN },
    });
  });
});
