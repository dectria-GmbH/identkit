import { describe, expect, it } from "vitest";
import { googleProvider, InvalidArgumentError } from "../src/index.js";
import { oidcPolicy, oidcSetup, REDIRECT_URI } from "./oidc-helpers.js";

/** Claims exactly as given, without the helper's default `hd`. */
const google = (email: string, sub: string, extra: Record<string, unknown> = {}) => ({
  sub,
  email,
  email_verified: true,
  ...extra,
});

describe("google address authority", () => {
  it("rule: a verified gmail.com address binds to the existing account", async () => {
    const t = await oidcSetup();
    const existing = await t.ik.accounts.create({ email: "person@gmail.com" });
    if (existing.status !== "created") throw new Error(existing.status);
    const result = await t.signInWith("google", google("Person@GMAIL.com", "g-1"));
    if (result.status !== "signed_in") throw new Error(result.status);
    expect(result.account.id).toBe(existing.account.id);
    expect(result.linkCreated).toBe(true);
  });

  it("rule: a verified address binds when hd names its domain", async () => {
    const t = await oidcSetup();
    const existing = await t.ik.accounts.create({ email: "bob@corp.example" });
    if (existing.status !== "created") throw new Error(existing.status);
    const result = await t.signInWith(
      "google",
      google("bob@Corp.Example", "g-2", { hd: "corp.example" }),
    );
    if (result.status !== "signed_in") throw new Error(result.status);
    expect(result.account.id).toBe(existing.account.id);
  });

  it("rule: hd compares with the address domain without regard to case", async () => {
    const t = await oidcSetup();
    const existing = await t.ik.accounts.create({ email: "bob@corp.example" });
    if (existing.status !== "created") throw new Error(existing.status);
    const result = await t.signInWith(
      "google",
      google("bob@corp.example", "g-11", { hd: "CORP.EXAMPLE" }),
    );
    if (result.status !== "signed_in") throw new Error(result.status);
    expect(result.account.id).toBe(existing.account.id);
  });

  it("rule: hd of a parent or a sub domain of the address does not bind", async () => {
    const t = await oidcSetup();
    expect(
      await t.signInWith("google", google("bob@corp.example", "g-12", { hd: "example" })),
    ).toEqual({ status: "refused", reason: "unhosted_address" });
    expect(
      await t.signInWith("google", google("bob@sub.corp.example", "g-13", { hd: "corp.example" })),
    ).toEqual({ status: "refused", reason: "unhosted_address" });
    expect(
      await t.signInWith("google", google("bob@corp.example", "g-14", { hd: "sub.corp.example" })),
    ).toEqual({ status: "refused", reason: "unhosted_address" });
  });

  it("rule: a gmail.com domain with a trailing dot is not a hosted address", async () => {
    const t = await oidcSetup();
    expect(await t.signInWith("google", google("bob@gmail.com.", "g-15"))).toEqual({
      status: "refused",
      reason: "unhosted_address",
    });
  });

  it("rule: a token without an email claim does not bind, also with hd", async () => {
    const t = await oidcSetup();
    expect(
      await t.signInWith("google", {
        sub: "g-16",
        email_verified: true,
        hd: "corp.example",
      }),
    ).toEqual({ status: "refused", reason: "unverified_address" });
  });

  it("rule: a verified address without hd outside gmail.com does not bind", async () => {
    const t = await oidcSetup();
    const existing = await t.ik.accounts.create({ email: "bob@corp.example" });
    if (existing.status !== "created") throw new Error(existing.status);
    expect(await t.signInWith("google", google("bob@corp.example", "former-holder"))).toEqual({
      status: "refused",
      reason: "unhosted_address",
    });
    expect(await t.ik.oidc.listLinks(existing.account.id)).toEqual([]);
    expect(t.audit.ofType("oidc.binding_refused").at(-1)).toMatchObject({
      reason: "unhosted_address",
    });
    // The refused subject left no link, so the owner's own hosted subject still binds.
    const owner = await t.signInWith(
      "google",
      google("bob@corp.example", "real-owner", { hd: "corp.example" }),
    );
    expect(owner.status === "signed_in" && owner.account.id).toBe(existing.account.id);
  });

  it("rule: an unhosted address creates no account on first sign-in", async () => {
    const t = await oidcSetup({ policy: { ...oidcPolicy, createAccountOnFirstSignIn: true } });
    expect(await t.signInWith("google", google("new@corp.example", "g-3"))).toEqual({
      status: "refused",
      reason: "unhosted_address",
    });
    expect(await t.ik.accounts.findByEmail("new@corp.example")).toBeNull();
  });

  it("rule: hd of another domain than the address does not bind", async () => {
    const t = await oidcSetup();
    await t.ik.accounts.create({ email: "bob@corp.example" });
    expect(
      await t.signInWith("google", google("bob@corp.example", "g-4", { hd: "other.example" })),
    ).toEqual({ status: "refused", reason: "unhosted_address" });
  });

  it("rule: googlemail.com is not a hosted address", async () => {
    const t = await oidcSetup();
    expect(await t.signInWith("google", google("person@googlemail.com", "g-5"))).toEqual({
      status: "refused",
      reason: "unhosted_address",
    });
  });

  it("rule: an unverified address does not bind, also on gmail.com or with hd", async () => {
    const t = await oidcSetup();
    expect(
      await t.signInWith("google", google("p@gmail.com", "g-6", { email_verified: false })),
    ).toEqual({ status: "refused", reason: "unverified_address" });
    expect(
      await t.signInWith(
        "google",
        google("p@corp.example", "g-7", { email_verified: false, hd: "corp.example" }),
      ),
    ).toEqual({ status: "refused", reason: "unverified_address" });
  });

  it("rule: a linked subject signs in by sub, whatever host its address has", async () => {
    const t = await oidcSetup();
    const legacy = await t.ik.accounts.create({ email: "legacy@corp.example" });
    if (legacy.status !== "created") throw new Error(legacy.status);
    await t.ik.oidc.importLink({
      accountId: legacy.account.id,
      provider: "google",
      subject: "g-8",
    });
    const result = await t.signInWith("google", google("legacy@corp.example", "g-8"));
    if (result.status !== "signed_in") throw new Error(result.status);
    expect(result.account.id).toBe(legacy.account.id);
    expect(result.linkCreated).toBe(false);
  });

  it("rule: trustUnhostedVerifiedEmail binds a verified address without hd", async () => {
    const t = await oidcSetup({ google: { trustUnhostedVerifiedEmail: true } });
    const existing = await t.ik.accounts.create({ email: "bob@corp.example" });
    if (existing.status !== "created") throw new Error(existing.status);
    const result = await t.signInWith("google", google("bob@corp.example", "g-9"));
    if (result.status !== "signed_in") throw new Error(result.status);
    expect(result.account.id).toBe(existing.account.id);
    expect(
      await t.signInWith("google", google("x@corp.example", "g-10", { email_verified: false })),
    ).toEqual({ status: "refused", reason: "unverified_address" });
  });

  it("rule: trustUnhostedVerifiedEmail must be a boolean", () => {
    expect(() =>
      googleProvider({
        clientId: "c",
        clientSecret: "s",
        redirectUri: REDIRECT_URI,
        trustUnhostedVerifiedEmail: "yes" as unknown as boolean,
      }),
    ).toThrow(InvalidArgumentError);
  });
});
