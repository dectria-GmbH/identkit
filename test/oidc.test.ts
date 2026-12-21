import { describe, expect, it } from "vitest";
import {
  createMemoryStore,
  googleProvider,
  InvalidArgumentError,
  MethodNotAllowedError,
  MICROSOFT_CONSUMER_TENANT_ID,
  NotConfiguredError,
  type OidcBindRequest,
} from "../src/index.js";
import { mfaPolicy, setup, testConfig, testOidcConfig } from "./helpers.js";
import {
  ACME,
  googleClaims,
  guid,
  msClaims,
  oidcPolicy,
  oidcSetup,
  OTHER_TENANT,
  REDIRECT_URI,
  TENANT,
} from "./oidc-helpers.js";

describe("oidc sign-in", () => {
  it("flow: begin asks for code with PKCE S256, state and nonce; finish signs in and binds", async () => {
    const t = await oidcSetup();
    const begun = await t.ik.oidc.begin({ provider: "google", loginHint: "person@example.org" });
    const url = new URL(begun.authorizationUrl);
    expect(`${url.origin}${url.pathname}`).toBe("https://accounts.google.com/o/oauth2/v2/auth");
    const q = url.searchParams;
    expect(q.get("response_type")).toBe("code");
    expect(q.get("client_id")).toBe("google-client-id");
    expect(q.get("redirect_uri")).toBe(REDIRECT_URI);
    expect(q.get("scope")).toBe("openid email profile");
    expect(q.get("code_challenge_method")).toBe("S256");
    expect(q.get("code_challenge")).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(q.get("state")).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(q.get("nonce")).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(q.get("login_hint")).toBe("person@example.org");
    expect(q.has("prompt")).toBe(false);
    // The transaction is sealed: neither state, nonce nor verifier shows in it.
    expect(begun.transaction).not.toContain(q.get("state"));
    expect(begun.transaction).not.toContain(q.get("nonce"));
    expect(begun.expiresAt.getTime() - t.clock.now().getTime()).toBe(600_000);

    const claims = googleClaims("Person@Example.org");
    const params = await t.fakes.google.authorize(begun.authorizationUrl, claims);
    const result = await t.ik.oidc.finish({ transaction: begun.transaction, params });
    if (result.status !== "signed_in") throw new Error(`not signed in: ${result.status}`);
    expect(result.accountCreated).toBe(true);
    expect(result.linkCreated).toBe(true);
    expect(result.account.email).toBe("person@example.org");
    expect(result.session.authMethods).toEqual(["oidc"]);
    expect(result.session.stepUp).toBeNull();
    expect((await t.ik.sessions.validate(result.token))?.accountId).toBe(result.account.id);

    const links = await t.ik.oidc.listLinks(result.account.id);
    expect(links).toEqual([
      expect.objectContaining({
        provider: "google",
        issuer: "https://accounts.google.com",
        subject: claims["sub"],
        tenantId: null,
        source: "sign_in",
      }),
    ]);
    expect(t.audit.ofType("oidc.link_created")).toEqual([
      expect.objectContaining({
        accountId: result.account.id,
        linkId: links[0]?.id,
        provider: "google",
      }),
    ]);
    expect(t.audit.ofType("oidc.signed_in")).toEqual([
      expect.objectContaining({ accountId: result.account.id, sessionId: result.session.id }),
    ]);
    expect(t.audit.ofType("session.created").at(-1)?.method).toBe("oidc");
  });

  it("rule: audit events carry no token, code, subject or address", async () => {
    const t = await oidcSetup();
    const claims = googleClaims("secretive@example.org", { sub: "subject-1234567" });
    const begun = await t.ik.oidc.begin({ provider: "google" });
    const params = await t.fakes.google.authorize(begun.authorizationUrl, claims);
    const result = await t.ik.oidc.finish({ transaction: begun.transaction, params });
    expect(result.status).toBe("signed_in");
    await t.signInWith("google", googleClaims("other@example.org", { email_verified: false }));
    const dump = JSON.stringify(t.audit.events);
    for (const secret of [
      "subject-1234567",
      "secretive@example.org",
      "other@example.org",
      params.get("code") ?? "",
      begun.transaction,
      "google-client-secret",
    ]) {
      expect(dump).not.toContain(secret);
    }
    expect(dump).not.toMatch(/eyJ[A-Za-z0-9_-]+\./);
  });

  it("rule: a second sign-in uses the link and the cached keys", async () => {
    const t = await oidcSetup();
    const claims = googleClaims("person@example.org");
    const first = await t.signInWith("google", claims);
    const second = await t.signInWith("google", { ...claims, email: "renamed@example.org" });
    if (first.status !== "signed_in" || second.status !== "signed_in") throw new Error("no");
    expect(second.account.id).toBe(first.account.id);
    expect(second.linkCreated).toBe(false);
    expect(second.accountCreated).toBe(false);
    expect(t.fakes.google.requests()).toEqual({ token: 2, jwks: 1 });
  });

  it("rule: Microsoft binds by (tid, oid) with a domain-verified address and asks to select an account", async () => {
    const t = await oidcSetup();
    const begun = await t.ik.oidc.begin({ provider: "microsoft" });
    const url = new URL(begun.authorizationUrl);
    expect(`${url.origin}${url.pathname}`).toBe(
      "https://login.microsoftonline.com/common/oauth2/v2.0/authorize",
    );
    expect(url.searchParams.get("prompt")).toBe("select_account");
    expect(url.searchParams.get("scope")).toBe("openid email profile");
    const claims = msClaims("worker@contoso.example");
    const params = await t.fakes.microsoft.authorize(begun.authorizationUrl, claims);
    const result = await t.ik.oidc.finish({ transaction: begun.transaction, params });
    if (result.status !== "signed_in") throw new Error(result.status);
    const [link] = await t.ik.oidc.listLinks(result.account.id);
    expect(link).toMatchObject({
      provider: "microsoft",
      tenantId: TENANT,
      subject: claims["oid"],
      issuer: `https://login.microsoftonline.com/${TENANT}/v2.0`,
    });
  });

  it("rule: the address never links - a second subject with the same address is refused", async () => {
    const t = await oidcSetup();
    const first = await t.signInWith("microsoft", msClaims("worker@contoso.example"));
    expect(first.status).toBe("signed_in");
    // Same address, other object id (for example a guest or a re-created user).
    const second = await t.signInWith("microsoft", msClaims("worker@contoso.example"));
    expect(second).toEqual({ status: "refused", reason: "account_has_link" });
    expect(t.audit.ofType("oidc.binding_refused").at(-1)).toMatchObject({
      reason: "account_has_link",
      provider: "microsoft",
    });
  });

  it("rule: one provider per account by default; linksPerAccount any allows more", async () => {
    const strict = await oidcSetup();
    expect((await strict.signInWith("microsoft", msClaims("both@example.org"))).status).toBe(
      "signed_in",
    );
    expect(await strict.signInWith("google", googleClaims("both@example.org"))).toEqual({
      status: "refused",
      reason: "account_has_link",
    });

    const relaxed = await oidcSetup({ linksPerAccount: "any" });
    const ms = await relaxed.signInWith("microsoft", msClaims("both@example.org"));
    const google = await relaxed.signInWith("google", googleClaims("both@example.org"));
    if (ms.status !== "signed_in" || google.status !== "signed_in") throw new Error("no");
    expect(google.account.id).toBe(ms.account.id);
    expect(await relaxed.ik.oidc.listLinks(ms.account.id)).toHaveLength(2);
  });

  it("rule: the Microsoft consumer tenant never binds, but an imported consumer link signs in", async () => {
    const t = await oidcSetup();
    const consumer = msClaims("person@outlook.example", {
      tid: MICROSOFT_CONSUMER_TENANT_ID,
      xms_edov: true,
    });
    expect(await t.signInWith("microsoft", consumer)).toEqual({
      status: "refused",
      reason: "consumer_tenant",
    });
    expect(t.audit.ofType("oidc.binding_refused").at(-1)?.reason).toBe("consumer_tenant");

    const account = await t.ik.accounts.create({ email: "person@outlook.example" });
    if (account.status !== "created") throw new Error("no account");
    const imported = await t.ik.oidc.importLink({
      accountId: account.account.id,
      provider: "microsoft",
      tenantId: MICROSOFT_CONSUMER_TENANT_ID.toUpperCase(),
      objectId: String(consumer["oid"]),
    });
    expect(imported.status).toBe("imported");
    const result = await t.signInWith("microsoft", consumer);
    if (result.status !== "signed_in") throw new Error(result.status);
    expect(result.account.id).toBe(account.account.id);
  });

  it("rule: Microsoft without xms_edov binds only with upnAsAddress, by preferred_username", async () => {
    const strict = await oidcSetup();
    const claims = msClaims("unused@contoso.example", {
      xms_edov: undefined,
      preferred_username: "upn.person@contoso.example",
    });
    expect(await strict.signInWith("microsoft", claims)).toEqual({
      status: "refused",
      reason: "unverified_address",
    });
    expect(
      await strict.signInWith("microsoft", { ...claims, oid: guid(), xms_edov: false }),
    ).toEqual({ status: "refused", reason: "unverified_address" });

    const upn = await oidcSetup({ microsoft: { upnAsAddress: true } });
    const result = await upn.signInWith("microsoft", claims);
    if (result.status !== "signed_in") throw new Error(result.status);
    expect(result.account.email).toBe("upn.person@contoso.example");
  });

  it("rule: a Microsoft guest never binds by default; allowGuests binds it by xms_edov only", async () => {
    const t = await oidcSetup({ microsoftTenant: TENANT, microsoft: { upnAsAddress: true } });
    const refusedAsGuest = { status: "refused", reason: "guest_account" };
    // An invited personal account: Microsoft marks its address verified, idp is live.com. It is
    // a personal account, so binding rule 2 refuses it first.
    const personalGuest = msClaims("victim@mail.example", { idp: "live.com" });
    expect(await t.signInWith("microsoft", personalGuest)).toEqual({
      status: "refused",
      reason: "consumer_tenant",
    });
    // A guest homed in another tenant: idp is that tenant's STS.
    const tenantGuest = msClaims("g@fabrikam.example", {
      idp: `https://sts.windows.net/${OTHER_TENANT}/`,
    });
    expect(await t.signInWith("microsoft", tenantGuest)).toEqual(refusedAsGuest);
    // The optional claim acct is 1 for a guest.
    expect(await t.signInWith("microsoft", msClaims("a@fabrikam.example", { acct: 1 }))).toEqual(
      refusedAsGuest,
    );
    // A SAML-federated guest has no xms_edov; its preferred_username is not a tenant UPN. Its
    // idp is not a Microsoft STS URI, so identkit cannot classify it: refused apart.
    const federatedGuest = msClaims("unused@fabrikam.example", {
      xms_edov: false,
      idp: "https://adfs.fabrikam.example/adfs/services/trust",
      preferred_username: "boss@contoso.example",
    });
    expect(await t.signInWith("microsoft", federatedGuest)).toEqual({
      status: "refused",
      reason: "unclassified_idp",
    });
    expect(t.audit.ofType("oidc.binding_refused").map((e) => e.reason)).toEqual([
      "consumer_tenant",
      "guest_account",
      "guest_account",
      "unclassified_idp",
    ]);
    // A member: idp absent, equal to iss, or the STS URI of its own tenant.
    for (const idp of [undefined, `https://login.microsoftonline.com/${TENANT}/v2.0`]) {
      const member = await t.signInWith(
        "microsoft",
        msClaims(`m${guid()}@contoso.example`, { idp }),
      );
      expect(member.status).toBe("signed_in");
    }
    // Exactly the sts.windows.net URI of its own tenant, without acct. (The
    // login.microsoftonline.com shape of the own tenant equals iss and is covered above.)
    for (const idp of [`https://sts.windows.net/${TENANT}/`]) {
      const stsMember = msClaims(`s${guid()}@contoso.example`, { idp });
      expect((await t.signInWith("microsoft", stsMember)).status, idp).toBe("signed_in");
    }
    // The tenant id in idp compares without case. TENANT has no hex letters, so use one with.
    const lettered = "aaaabbbb-cccc-4ddd-8eee-ffff00001111";
    const anyTenant = await oidcSetup();
    for (const idp of [
      `https://sts.windows.net/${lettered.toUpperCase()}/`,
      `https://login.microsoftonline.com/${lettered.toUpperCase()}/v2.0`,
    ]) {
      const upper = msClaims(`c${guid()}@contoso.example`, { tid: lettered, idp });
      expect((await anyTenant.signInWith("microsoft", upper)).status, idp).toBe("signed_in");
    }

    const open = await oidcSetup({
      microsoftTenant: TENANT,
      microsoft: { upnAsAddress: true, allowGuests: true },
    });
    const bound = await open.signInWith("microsoft", tenantGuest);
    if (bound.status !== "signed_in") throw new Error(bound.status);
    expect(bound.account.email).toBe("g@fabrikam.example");
    // Never by preferred_username for a guest, even with upnAsAddress.
    expect(await open.signInWith("microsoft", federatedGuest)).toEqual({
      status: "refused",
      reason: "unverified_address",
    });
  });

  it("rule: acct 1 is a guest; acct 0 admits only an unclassified idp, by xms_edov", async () => {
    const t = await oidcSetup({ microsoftTenant: TENANT, microsoft: { upnAsAddress: true } });
    const foreignIdp = `https://sts.windows.net/${OTHER_TENANT}/`;
    const adfsIdp = "https://adfs.contoso.example/adfs/services/trust";
    // acct 0 with an idp that identkit cannot classify binds by email with xms_edov true.
    for (const acct of [0, "0"]) {
      const email = `m${guid()}@contoso.example`;
      const result = await t.signInWith("microsoft", msClaims(email, { acct, idp: adfsIdp }));
      if (result.status !== "signed_in") throw new Error(`${String(acct)}: ${result.status}`);
      expect(result.account.email).toBe(email);
    }
    // But never by preferred_username, also with upnAsAddress: SAML/WS-Fed has no xms_edov.
    const samlMember = msClaims("unused@victim.example", {
      acct: 0,
      idp: "https://idp.saml.example/saml",
      xms_edov: false,
      preferred_username: "alice@victim.example",
    });
    expect(await t.signInWith("microsoft", samlMember)).toEqual({
      status: "refused",
      reason: "unverified_address",
    });
    expect(await t.ik.accounts.findByEmail("alice@victim.example")).toBeNull();
    // acct 0 never overrides an STS URI of another tenant: still a guest.
    for (const acct of [0, "0"]) {
      const external = msClaims(`x${guid()}@fabrikam.example`, { acct, idp: foreignIdp });
      expect(await t.signInWith("microsoft", external), String(acct)).toEqual({
        status: "refused",
        reason: "guest_account",
      });
    }
    // acct 0 with idp absent stays a plain member: it may bind by preferred_username.
    const upnMember = msClaims("unused@contoso.example", {
      acct: 0,
      xms_edov: undefined,
      preferred_username: `upn${guid()}@contoso.example`,
    });
    const byUpn = await t.signInWith("microsoft", upnMember);
    if (byUpn.status !== "signed_in") throw new Error(byUpn.status);
    expect(byUpn.account.email).toBe(upnMember["preferred_username"]);
    // acct 1 is a guest, also with the STS URI of the token's own tenant.
    for (const acct of [1, "1"]) {
      const claims = msClaims(`g${guid()}@contoso.example`, {
        acct,
        idp: `https://sts.windows.net/${TENANT}/`,
      });
      expect(await t.signInWith("microsoft", claims), String(acct)).toEqual({
        status: "refused",
        reason: "guest_account",
      });
    }
    // Any other acct value is ignored: idp decides.
    for (const acct of [2, true, "member", null]) {
      const label = JSON.stringify(acct);
      const unknown = msClaims(`u${guid()}@contoso.example`, { acct, idp: adfsIdp });
      expect(await t.signInWith("microsoft", unknown), label).toEqual({
        status: "refused",
        reason: "unclassified_idp",
      });
      const foreign = msClaims(`f${guid()}@contoso.example`, { acct, idp: foreignIdp });
      expect(await t.signInWith("microsoft", foreign), label).toEqual({
        status: "refused",
        reason: "guest_account",
      });
      const member = msClaims(`m${guid()}@contoso.example`, { acct });
      expect((await t.signInWith("microsoft", member)).status, label).toBe("signed_in");
    }
  });

  it("rule: only exact Microsoft STS URIs classify; look-alikes are unclassified", async () => {
    const t = await oidcSetup({ microsoftTenant: TENANT, microsoft: { upnAsAddress: true } });
    const lookAlikes = [
      `https://user:pw@sts.windows.net/${TENANT}/`,
      `https://sts.windows.net:8443/${TENANT}/`,
      `https://\u017Fts.windows.net/${TENANT}/`,
      `https://sts\u3002windows.net/${TENANT}/`,
      `https://STS.windows.net\u200B/${TENANT}/`,
      `https://STS.WINDOWS.NET/${TENANT}/`,
      `https://sts.windows.net/x/../${TENANT}/`,
      `https://sts.windows.net/%2e%2e/${TENANT}/`,
      `https:\\sts.windows.net\\${TENANT}\\`,
      `https:sts.windows.net/${TENANT}/`,
      `https:/sts.windows.net/${TENANT}/`,
      ` https://sts.windows.net/${TENANT}/`,
      `https://sts.windows.net/${TENANT}/ `,
      `https://sts.windows.net/${TENANT}/?x#y`,
      `https://sts.windows.net/${TENANT}`,
      `https://sts.windows.net/{${TENANT}}/`,
      // 36 characters in the tenant id place, but not a GUID.
      `https://sts.windows.net/${"z".repeat(8)}-${TENANT.slice(9)}/`,
      `https://login.microsoftonline.com/${TENANT}/`,
      `https://login.microsoftonline.com/${TENANT}/v2.0/`,
      `https://sts.windows.net.evil.example/${TENANT}/`,
      // Extra path segments around the own tenant id.
      `https://sts.windows.net/${TENANT}/x/`,
      `https://sts.windows.net/${TENANT}//`,
      `https://login.microsoftonline.com/${TENANT}/x/v2.0`,
    ];
    for (const idp of lookAlikes) {
      const email = `l${guid()}@contoso.example`;
      expect(await t.signInWith("microsoft", msClaims(email, { idp })), idp).toEqual({
        status: "refused",
        reason: "unclassified_idp",
      });
      expect(await t.ik.accounts.findByEmail(email), idp).toBeNull();
    }
    // A look-alike of another tenant's STS URI is unclassified, not a recognised guest.
    for (const idp of [
      `https://sts.windows.net:8443/${OTHER_TENANT}/`,
      `https://sts.windows.net/${OTHER_TENANT}/?x`,
    ]) {
      expect(
        await t.signInWith("microsoft", msClaims(`o${guid()}@x.example`, { idp })),
        idp,
      ).toEqual({ status: "refused", reason: "unclassified_idp" });
    }
  });

  it("rule: an STS URI of another tenant is a guest in both shapes", async () => {
    const t = await oidcSetup({ microsoftTenant: TENANT });
    for (const idp of [
      `https://sts.windows.net/${OTHER_TENANT}/`,
      `https://login.microsoftonline.com/${OTHER_TENANT}/v2.0`,
    ]) {
      expect(
        await t.signInWith("microsoft", msClaims(`o${guid()}@x.example`, { idp })),
        idp,
      ).toEqual({ status: "refused", reason: "guest_account" });
    }
  });

  it("rule: google.com, facebook.com and mail are guests, also with acct 0", async () => {
    const t = await oidcSetup({ microsoftTenant: TENANT, microsoft: { upnAsAddress: true } });
    const idps = ["google.com", "facebook.com", "mail", "Google.COM", "MAIL", " mail "];
    for (const idp of [...idps, "ExternalAzureAD", "externalazuread"]) {
      for (const acct of [0, "0", undefined]) {
        const email = `e${guid()}@gmail.example`;
        const label = `${idp} ${String(acct)}`;
        const claims = msClaims(email, { idp, acct, xms_edov: true });
        expect(await t.signInWith("microsoft", claims), label).toEqual({
          status: "refused",
          reason: "guest_account",
        });
        expect(await t.ik.accounts.findByEmail(email), label).toBeNull();
      }
    }
    // With allowGuests such a guest binds by its verified email, never by preferred_username.
    const open = await oidcSetup({
      microsoftTenant: TENANT,
      microsoft: { upnAsAddress: true, allowGuests: true },
    });
    const bound = await open.signInWith(
      "microsoft",
      msClaims("otp.person@gmail.example", { idp: "google.com", acct: 0 }),
    );
    if (bound.status !== "signed_in") throw new Error(bound.status);
    expect(bound.account.email).toBe("otp.person@gmail.example");
    const upnOnly = msClaims("unused@gmail.example", {
      idp: "mail",
      acct: 0,
      xms_edov: undefined,
      preferred_username: "upn.otp@gmail.example",
    });
    expect(await open.signInWith("microsoft", upnOnly)).toEqual({
      status: "refused",
      reason: "unverified_address",
    });
  });

  it("rule: a personal Microsoft account never binds, also with acct 0", async () => {
    const open = await oidcSetup({ microsoft: { allowGuests: true } });
    for (const overrides of [
      { acct: 0, idp: "live.com" },
      { acct: "0", idp: `https://sts.windows.net/${MICROSOFT_CONSUMER_TENANT_ID}/` },
      { acct: 0, tid: MICROSOFT_CONSUMER_TENANT_ID },
    ]) {
      const email = `p${guid()}@mail.example`;
      const label = JSON.stringify(overrides);
      expect(await open.signInWith("microsoft", msClaims(email, overrides)), label).toEqual({
        status: "refused",
        reason: "consumer_tenant",
      });
      expect(await open.ik.accounts.findByEmail(email), label).toBeNull();
    }
  });

  it("rule: an idp that identkit cannot classify refuses unclassified_idp", async () => {
    const t = await oidcSetup({ microsoftTenant: TENANT, microsoft: { upnAsAddress: true } });
    const unknownIdps = [
      "https://adfs.contoso.example/adfs/services/trust",
      "google.com.example",
      "gmail",
      `http://sts.windows.net/${TENANT}/`,
      "https://sts.windows.net/not-a-tenant/",
      `https://sts.example/${TENANT}/`,
      42,
    ];
    for (const idp of unknownIdps) {
      const email = `u${guid()}@contoso.example`;
      const label = String(idp);
      expect(await t.signInWith("microsoft", msClaims(email, { idp })), label).toEqual({
        status: "refused",
        reason: "unclassified_idp",
      });
      expect(await t.ik.accounts.findByEmail(email), label).toBeNull();
    }
    expect(t.audit.ofType("oidc.binding_refused").at(-1)?.reason).toBe("unclassified_idp");

    // allowGuests treats it like a guest: it binds by email with xms_edov true, never by
    // preferred_username.
    const open = await oidcSetup({
      microsoftTenant: TENANT,
      microsoft: { upnAsAddress: true, allowGuests: true },
    });
    const adfsIdp = unknownIdps[0];
    const bound = await open.signInWith(
      "microsoft",
      msClaims("fed@contoso.example", { idp: adfsIdp }),
    );
    if (bound.status !== "signed_in") throw new Error(bound.status);
    expect(bound.account.email).toBe("fed@contoso.example");
    const upnOnly = msClaims("unused@contoso.example", {
      idp: adfsIdp,
      xms_edov: undefined,
      preferred_username: "upn.fed@contoso.example",
    });
    expect(await open.signInWith("microsoft", upnOnly)).toEqual({
      status: "refused",
      reason: "unverified_address",
    });
  });

  it("rule: an invited personal Microsoft account never binds, also with allowGuests", async () => {
    const open = await oidcSetup({
      microsoftTenant: TENANT,
      microsoft: { upnAsAddress: true, allowGuests: true },
    });
    const personalIdps = [
      "live.com",
      "LIVE.COM",
      "Microsoft account",
      " microsoft ACCOUNT ",
      "https://login.live.com",
      `https://sts.windows.net/${MICROSOFT_CONSUMER_TENANT_ID}/`,
      `https://login.microsoftonline.com/${MICROSOFT_CONSUMER_TENANT_ID.toUpperCase()}/v2.0`,
    ];
    for (const idp of personalIdps) {
      const email = `p${guid()}@mail.example`;
      expect(await open.signInWith("microsoft", msClaims(email, { idp })), idp).toEqual({
        status: "refused",
        reason: "consumer_tenant",
      });
      expect(await open.ik.accounts.findByEmail(email), idp).toBeNull();
    }
  });

  it("rule: an address that normalization changes beyond ASCII case does not bind", async () => {
    const t = await oidcSetup();
    const kate = await t.ik.accounts.create({ email: "kate@example.org" });
    if (kate.status !== "created") throw new Error(kate.status);
    // U+212A KELVIN SIGN lowercases to an ASCII "k".
    expect(await t.signInWith("google", googleClaims("\u212Aate@example.org"))).toEqual({
      status: "refused",
      reason: "unverified_address",
    });
    expect(await t.ik.oidc.listLinks(kate.account.id)).toEqual([]);
    // ASCII case alone may differ.
    const ascii = await t.signInWith("google", googleClaims("KATE@Example.org"));
    if (ascii.status !== "signed_in") throw new Error(ascii.status);
    expect(ascii.account.id).toBe(kate.account.id);
  });

  it("rule: allowedTenants and a tenant authority restrict who signs in at all", async () => {
    const t = await oidcSetup({ microsoft: { allowedTenants: [TENANT.toUpperCase()] } });
    expect((await t.signInWith("microsoft", msClaims("a@contoso.example"))).status).toBe(
      "signed_in",
    );
    expect(
      await t.signInWith("microsoft", msClaims("b@fabrikam.example", { tid: OTHER_TENANT })),
    ).toEqual({ status: "refused", reason: "organization_not_allowed" });
    expect(t.audit.ofType("oidc.sign_in_failed").at(-1)?.reason).toBe("organization_not_allowed");

    const orgs = await oidcSetup({ microsoftTenant: "organizations" });
    expect(
      await orgs.signInWith(
        "microsoft",
        msClaims("p@outlook.example", { tid: MICROSOFT_CONSUMER_TENANT_ID }),
      ),
    ).toEqual({ status: "refused", reason: "organization_not_allowed" });
  });

  it("rule: Google binds only a verified address; hostedDomains restricts", async () => {
    const t = await oidcSetup({ google: { hostedDomains: ["example.org"] } });
    expect(
      await t.signInWith(
        "google",
        googleClaims("p@example.org", { email_verified: false, hd: "example.org" }),
      ),
    ).toEqual({ status: "refused", reason: "unverified_address" });
    expect(await t.signInWith("google", googleClaims("p@example.org", { hd: undefined }))).toEqual({
      status: "refused",
      reason: "organization_not_allowed",
    });
    expect(
      (await t.signInWith("google", googleClaims("p@example.org", { hd: "example.org" }))).status,
    ).toBe("signed_in");
  });

  it("rule: a first sign-in binds to the existing account of the address", async () => {
    const t = await oidcSetup();
    const byCode = await t.signIn("existing@example.org");
    const result = await t.signInWith("google", googleClaims("existing@example.org"));
    if (result.status !== "signed_in") throw new Error(result.status);
    expect(result.account.id).toBe(byCode.account.id);
    expect(result.accountCreated).toBe(false);
    expect(result.linkCreated).toBe(true);
  });

  it("rule: no account for the address follows createAccountOnFirstSignIn", async () => {
    const t = await oidcSetup({ policy: { ...oidcPolicy, createAccountOnFirstSignIn: false } });
    expect(await t.signInWith("google", googleClaims("nobody@example.org"))).toEqual({
      status: "refused",
      reason: "no_account",
    });
    expect(await t.ik.accounts.findByEmail("nobody@example.org")).toBeNull();
    expect(t.audit.ofType("oidc.binding_refused").at(-1)).toMatchObject({
      reason: "no_account",
      addressDigest: expect.stringMatching(/^[0-9a-f]{64}$/),
    });
  });

  it("rule: the policy must list oidc", async () => {
    const t = await oidcSetup();
    const begun = await t.ik.oidc.begin({ provider: "google" });
    t.policy.current = mfaPolicy;
    await expect(t.ik.oidc.begin({ provider: "google" })).rejects.toBeInstanceOf(
      MethodNotAllowedError,
    );
    const params = await t.fakes.google.authorize(
      begun.authorizationUrl,
      googleClaims("x@example.org"),
    );
    await expect(
      t.ik.oidc.finish({ transaction: begun.transaction, params }),
    ).rejects.toBeInstanceOf(MethodNotAllowedError);
  });

  it("rule: mayBind can refuse a binding, sees the request, and is not asked for a linked subject", async () => {
    const requests: OidcBindRequest[] = [];
    let allow = false;
    const t = await oidcSetup({
      mayBind: (request) => {
        requests.push(request);
        return allow;
      },
    });
    const claims = msClaims("hooked@contoso.example");
    expect(await t.signInWith("microsoft", claims)).toEqual({
      status: "refused",
      reason: "refused_by_hook",
    });
    expect(requests).toEqual([
      {
        provider: "microsoft",
        kind: "microsoft",
        issuer: `https://login.microsoftonline.com/${TENANT}/v2.0`,
        subject: claims["oid"],
        tenantId: TENANT,
        email: "hooked@contoso.example",
        account: null,
      },
    ]);
    expect(await t.ik.accounts.findByEmail("hooked@contoso.example")).toBeNull();
    allow = true;
    expect((await t.signInWith("microsoft", claims)).status).toBe("signed_in");
    expect((await t.signInWith("microsoft", claims)).status).toBe("signed_in");
    expect(requests).toHaveLength(2);
  });

  it("rule: mayBind cannot override identkit's rules, and must return a boolean", async () => {
    const t = await oidcSetup({ mayBind: () => true });
    expect(
      await t.signInWith("google", googleClaims("x@example.org", { email_verified: false })),
    ).toEqual({ status: "refused", reason: "unverified_address" });
    const odd = await oidcSetup({ mayBind: (() => "yes") as unknown as () => boolean });
    await expect(odd.signInWith("google", googleClaims("y@example.org"))).rejects.toThrow(
      /boolean/,
    );
  });

  it("rule: a disabled account does not sign in through its link", async () => {
    const t = await oidcSetup();
    const claims = googleClaims("gone@example.org");
    const first = await t.signInWith("google", claims);
    if (first.status !== "signed_in") throw new Error(first.status);
    await t.ik.accounts.disable(first.account.id);
    expect(await t.signInWith("google", claims)).toEqual({
      status: "refused",
      reason: "account_disabled",
    });
  });

  it("rule: removeLink revokes the account's sessions; the subject can bind again", async () => {
    const t = await oidcSetup();
    const claims = googleClaims("reset@example.org");
    const first = await t.signInWith("google", claims);
    if (first.status !== "signed_in") throw new Error(first.status);
    const [link] = await t.ik.oidc.listLinks(first.account.id);
    if (!link) throw new Error("no link");
    expect(await t.ik.oidc.removeLink("other-account", link.id)).toBe(false);
    expect(await t.ik.oidc.removeLink(first.account.id, link.id)).toBe(true);
    expect(await t.ik.sessions.validate(first.token)).toBeNull();
    expect(t.audit.ofType("oidc.link_removed")).toEqual([
      expect.objectContaining({ accountId: first.account.id, linkId: link.id }),
    ]);
    expect(await t.ik.oidc.removeLink(first.account.id, link.id)).toBe(false);
    const again = await t.signInWith("google", claims);
    if (again.status !== "signed_in") throw new Error(again.status);
    expect(again.linkCreated).toBe(true);
    expect(again.account.id).toBe(first.account.id);
  });

  it("rule: the second factor rule of e-mail codes applies", async () => {
    const t = await oidcSetup({ privilegedEmails: ["admin@example.org"] });
    expect(await t.signInWith("google", googleClaims("admin@example.org"))).toEqual({
      status: "second_factor_unavailable",
      reason: "enrolment_required",
    });

    // An OIDC session has no step-up, so the factor is enrolled from an e-mail code session.
    const byCode = await t.signIn("mfa@example.org");
    const { secret } = await t.enrolTotp(byCode.token);
    const claims = googleClaims("mfa@example.org");
    t.policy.current = { ...mfaPolicy, signInMethods: ["email_otp", "passkey", "oidc"] };
    t.clock.advanceSeconds(30);
    const pending = await t.signInWith("google", claims);
    if (pending.status !== "second_factor_required") throw new Error(pending.status);
    expect(pending.methods).toEqual(["totp"]);
    const done = await t.ik.totp.verifySecondFactor(pending.pendingToken, {
      code: t.totpCode(secret),
    });
    if (done.status !== "signed_in") throw new Error(done.status);
    expect(done.session.authMethods).toEqual(["oidc", "totp"]);
  });

  it("rule: concurrent first sign-ins of one subject leave one link and one account", async () => {
    const t = await oidcSetup();
    const claims = googleClaims("race@example.org");
    const results = await Promise.all(
      Array.from({ length: 4 }, () => t.signInWith("google", claims)),
    );
    const ids = new Set(results.map((r) => (r.status === "signed_in" ? r.account.id : r.status)));
    expect([...ids]).toHaveLength(1);
    expect(results.filter((r) => r.status === "signed_in" && r.linkCreated)).toHaveLength(1);
    const [id] = ids;
    expect(await t.ik.oidc.listLinks(String(id))).toHaveLength(1);
  });
});

describe("oidc import", () => {
  it("rule: import is idempotent and keeps one subject on one account", async () => {
    const t = await oidcSetup();
    const a = await t.ik.accounts.create({ email: "a@example.org" });
    const b = await t.ik.accounts.create({ email: "b@example.org" });
    if (a.status !== "created" || b.status !== "created") throw new Error("no accounts");
    const objectId = guid();
    const input = {
      accountId: a.account.id,
      provider: "microsoft" as const,
      tenantId: TENANT,
      objectId: objectId.toUpperCase(),
    };
    const first = await t.ik.oidc.importLink(input);
    if (first.status !== "imported") throw new Error(first.status);
    expect(first.link).toMatchObject({ subject: objectId, tenantId: TENANT, source: "import" });
    expect(await t.ik.oidc.importLink(input)).toEqual({
      status: "already_linked",
      link: first.link,
    });
    expect(await t.ik.oidc.importLink({ ...input, accountId: b.account.id })).toEqual({
      status: "linked_elsewhere",
    });
    expect(
      await t.ik.oidc.importLink({ accountId: a.account.id, provider: "google", subject: "123" }),
    ).toEqual({ status: "account_has_link" });
    expect(
      await t.ik.oidc.importLink({ accountId: "missing", provider: "google", subject: "123" }),
    ).toEqual({ status: "no_account" });
    expect(t.audit.ofType("oidc.link_imported")).toHaveLength(1);
    expect(t.audit.ofType("oidc.link_imported")[0]).toMatchObject({
      accountId: a.account.id,
      provider: "microsoft",
    });
  });

  it("rule: an imported subject signs in to its account, whatever its token says of the address", async () => {
    const t = await oidcSetup();
    const legacy = await t.ik.accounts.create({ email: "legacy@example.org" });
    if (legacy.status !== "created") throw new Error("no account");
    await t.ik.oidc.importLink({
      accountId: legacy.account.id,
      provider: "google",
      subject: "google-sub-1",
    });
    const result = await t.signInWith(
      "google",
      googleClaims("changed@example.org", { sub: "google-sub-1", email_verified: false }),
    );
    if (result.status !== "signed_in") throw new Error(result.status);
    expect(result.account.id).toBe(legacy.account.id);
    expect(result.linkCreated).toBe(false);
  });

  it("rule: import refuses a disabled account and stores no link", async () => {
    const t = await oidcSetup();
    const created = await t.ik.accounts.create({ email: "disabled@example.org" });
    if (created.status !== "created") throw new Error("no account");
    const accountId = created.account.id;
    await t.ik.accounts.disable(accountId);
    expect(
      await t.ik.oidc.importLink({ accountId, provider: "google", subject: "google-sub-2" }),
    ).toEqual({ status: "account_disabled" });
    await t.store.accounts.setStatus(accountId, "active");
    expect(await t.ik.oidc.listLinks(accountId)).toEqual([]);
    expect(t.audit.ofType("oidc.link_imported")).toHaveLength(0);
  });

  it("rule: import refuses a disabled account also for a link that exists already", async () => {
    const t = await oidcSetup();
    const created = await t.ik.accounts.create({ email: "relinked@example.org" });
    if (created.status !== "created") throw new Error("no account");
    const accountId = created.account.id;
    const link = { accountId, provider: "google", subject: "google-sub-3" } as const;
    expect((await t.ik.oidc.importLink(link)).status).toBe("imported");
    await t.ik.accounts.disable(accountId);
    expect(await t.ik.oidc.importLink(link)).toEqual({ status: "account_disabled" });
    expect(t.audit.ofType("oidc.link_imported")).toHaveLength(1);
  });

  it("rule: import refuses a link that no configured provider can sign in", async () => {
    const t = await oidcSetup();
    const created = await t.ik.accounts.create({ email: "issuer@example.org" });
    if (created.status !== "created") throw new Error("no account");
    const accountId = created.account.id;
    await expect(
      t.ik.oidc.importLink({
        accountId,
        provider: "oidc",
        issuer: "https://idp.other.example",
        subject: "s",
      }),
    ).rejects.toThrow(new InvalidArgumentError("no configured provider signs in this link"));
    expect(
      (
        await t.ik.oidc.importLink({
          accountId,
          provider: "oidc",
          issuer: ACME.issuer,
          subject: "s",
        })
      ).status,
    ).toBe("imported");

    const googleOnly = setup({
      policy: oidcPolicy,
      config: { ...testConfig, oidc: testOidcConfig },
      oidc: { providers: [provider()] },
    });
    const other = await googleOnly.ik.accounts.create({ email: "google-only@example.org" });
    if (other.status !== "created") throw new Error("no account");
    await expect(
      googleOnly.ik.oidc.importLink({
        accountId: other.account.id,
        provider: "microsoft",
        tenantId: TENANT,
        objectId: guid(),
      }),
    ).rejects.toThrow(new InvalidArgumentError("no configured provider signs in this link"));
    expect(await googleOnly.ik.oidc.listLinks(other.account.id)).toEqual([]);
  });

  it("rule: import refuses malformed input", async () => {
    const t = await oidcSetup();
    await expect(
      t.ik.oidc.importLink({
        accountId: "a",
        provider: "microsoft",
        tenantId: "not-a-guid",
        objectId: guid(),
      }),
    ).rejects.toBeInstanceOf(InvalidArgumentError);
    await expect(
      t.ik.oidc.importLink({
        accountId: "a",
        provider: "oidc",
        issuer: "http://x.example",
        subject: "s",
      }),
    ).rejects.toBeInstanceOf(InvalidArgumentError);
    await expect(
      t.ik.oidc.importLink({ accountId: "a", provider: "google", subject: "" }),
    ).rejects.toBeInstanceOf(InvalidArgumentError);
  });
});

const provider = () =>
  googleProvider({ clientId: "c", clientSecret: "s", redirectUri: REDIRECT_URI });

describe("oidc configuration", () => {
  const withOidc = { ...testConfig, oidc: testOidcConfig };

  it("rule: without the oidc option every call throws NotConfiguredError", async () => {
    const t = setup();
    await expect(t.ik.oidc.begin({ provider: "google" })).rejects.toBeInstanceOf(
      NotConfiguredError,
    );
    await expect(t.ik.oidc.listLinks("a")).rejects.toBeInstanceOf(NotConfiguredError);
  });

  it("rule: the oidc option needs the config section, a sealer and a store with links", () => {
    expect(() => setup({ oidc: { providers: [provider()] } })).toThrow(/config\.oidc/);
    const store = createMemoryStore();
    const { oidcLinks: _dropped, ...withoutLinks } = store;
    expect(() =>
      setup({ config: withOidc, store: withoutLinks, oidc: { providers: [provider()] } }),
    ).toThrow(/store\.oidcLinks/);
    expect(() =>
      setup({ config: withOidc, oidc: { providers: [provider(), provider()] } }),
    ).toThrow(/duplicate provider id/);
    expect(() =>
      setup({
        config: withOidc,
        oidc: { providers: [{ ...provider() }] },
      }),
    ).toThrow(InvalidArgumentError);
  });

  it("rule: provider factories refuse unsafe URLs and bad tenants", () => {
    expect(() =>
      googleProvider({ clientId: "c", clientSecret: "s", redirectUri: "http://portal.example/cb" }),
    ).toThrow(InvalidArgumentError);
    expect(() =>
      googleProvider({ clientId: "c", clientSecret: "s", redirectUri: "http://localhost:3000/cb" }),
    ).not.toThrow();
    expect(() =>
      googleProvider({ clientId: "c", clientSecret: "", redirectUri: REDIRECT_URI }),
    ).toThrow(InvalidArgumentError);
    expect(() =>
      googleProvider({
        clientId: "c",
        clientSecret: "s",
        redirectUri: REDIRECT_URI,
        scopes: ["email"],
      }),
    ).toThrow(/openid/);
  });

  it("rule: the provider object does not carry the client secret", () => {
    const p = googleProvider({
      clientId: "c",
      clientSecret: "very-secret-value",
      redirectUri: REDIRECT_URI,
    });
    expect(JSON.stringify(p)).not.toContain("very-secret-value");
    expect(Object.isFrozen(p)).toBe(true);
  });

  it("rule: begin refuses an unknown provider", async () => {
    const t = await oidcSetup();
    await expect(t.ik.oidc.begin({ provider: "nope" })).rejects.toBeInstanceOf(
      InvalidArgumentError,
    );
  });
});
