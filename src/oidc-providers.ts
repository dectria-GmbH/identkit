import { InvalidArgumentError } from "./errors.js";
import { ID_TOKEN_ALGORITHMS, type IdTokenAlgorithm } from "./oidc-jwt.js";
import type { OidcProviderKind } from "./storage/types.js";

/**
 * Tenant id of Microsoft personal accounts (outlook.com, hotmail.com and others). Such an
 * account never binds by e-mail address: it belongs to no organization's tenant, so no tenant
 * administrator vouches for the domain of its address.
 */
export const MICROSOFT_CONSUMER_TENANT_ID = "9188040d-6c67-4c5b-b112-36a304b66dad";

const MICROSOFT_HOST = "https://login.microsoftonline.com";
const GOOGLE_ISSUER = "https://accounts.google.com";
const GUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const PROVIDER_ID = /^[a-z0-9][a-z0-9_-]{0,63}$/;
const MAX_SUBJECT_LENGTH = 255;

/**
 * An external OpenID Connect provider, created by `microsoftProvider`, `googleProvider` or
 * `oidcProvider`. The client secret stays inside identkit: it is not a property of this object.
 */
export interface OidcProvider {
  /** The name you pass to `oidc.begin({ provider })`. Unique among the configured providers. */
  readonly id: string;
  readonly kind: OidcProviderKind;
  readonly clientId: string;
  /** Register exactly this URI at the provider. */
  readonly redirectUri: string;
  readonly authorizationEndpoint: string;
  readonly tokenEndpoint: string;
  readonly jwksUri: string;
  readonly scopes: readonly string[];
}

/** The subject of a verified ID token and what identkit may bind it by. */
export interface ProviderIdentity {
  kind: OidcProviderKind;
  linkKey: string;
  issuer: string;
  subject: string;
  tenantId: string | null;
  /** The provider-verified address, or why the subject cannot bind by address. */
  address:
    | { ok: true; email: string }
    | {
        ok: false;
        reason:
          | "unverified_address"
          | "unhosted_address"
          | "consumer_tenant"
          | "guest_account"
          | "unclassified_idp";
      };
}

export type IdentifyResult =
  | { status: "ok"; identity: ProviderIdentity }
  /** The token is not one this provider issues for this client. */
  | { status: "invalid" }
  /** A valid token of a tenant or domain the operator does not allow. */
  | { status: "organization_not_allowed" };

export interface ProviderInternals {
  clientSecret: string;
  tokenEndpointAuthMethod: "client_secret_basic" | "client_secret_post";
  algorithms: readonly IdTokenAlgorithm[];
  prompt: string | null;
  /** Audiences besides the client id that an ID token may carry. Empty by default. */
  extraAudiences: ReadonlySet<string>;
  /** Checks the issuer and the provider-specific claims, and derives the link key. */
  identify(claims: Record<string, unknown>): IdentifyResult;
  /**
   * The issuer of every link this provider signs in, or null if the kind decides it: Google has
   * one issuer, and Microsoft's issuer is the tenant's own.
   */
  linkIssuer: string | null;
}

const registry = new WeakMap<OidcProvider, ProviderInternals>();

export function providerInternals(provider: OidcProvider): ProviderInternals {
  const internals = registry.get(provider);
  if (!internals) {
    throw new InvalidArgumentError(
      "an OIDC provider must come from microsoftProvider, googleProvider or oidcProvider",
    );
  }
  return internals;
}

/** Link key for a subject. A JSON array, so no part can be confused with another. */
export function linkKeyOf(kind: OidcProviderKind, ...parts: string[]): string {
  return JSON.stringify([kind, ...parts]);
}

export function isGuid(value: unknown): value is string {
  return typeof value === "string" && GUID.test(value);
}

export function microsoftIssuer(tenantId: string): string {
  return `${MICROSOFT_HOST}/${tenantId}/v2.0`;
}

export function isValidSubject(value: unknown): value is string {
  return typeof value === "string" && value.length > 0 && value.length <= MAX_SUBJECT_LENGTH;
}

function requireString(value: unknown, name: string, max = 2048): string {
  if (typeof value !== "string" || value.length === 0 || value.length > max) {
    throw new InvalidArgumentError(`${name} must be a non-empty string`);
  }
  return value;
}

function isLocalhost(url: URL): boolean {
  return url.hostname === "localhost" || url.hostname === "127.0.0.1" || url.hostname === "[::1]";
}

/** An absolute https URL without fragment; plain http only for localhost. */
export function requireUrl(value: unknown, name: string): string {
  const text = requireString(value, name);
  let url: URL;
  try {
    url = new URL(text);
  } catch {
    throw new InvalidArgumentError(`${name} must be an absolute URL`);
  }
  const secure = url.protocol === "https:" || (url.protocol === "http:" && isLocalhost(url));
  if (!secure || url.hash !== "" || url.username !== "" || url.password !== "") {
    throw new InvalidArgumentError(
      `${name} must be an https URL without fragment (http only for localhost)`,
    );
  }
  return text;
}

function requireScopes(value: unknown): readonly string[] {
  if (value === undefined) return Object.freeze(["openid", "email", "profile"]);
  if (
    !Array.isArray(value) ||
    !value.every((s) => typeof s === "string" && /^[\x21\x23-\x5b\x5d-\x7e]+$/.test(s)) ||
    !value.includes("openid")
  ) {
    throw new InvalidArgumentError("scopes must be scope tokens and include openid");
  }
  return Object.freeze(value.map(String));
}

function requirePrompt(value: unknown, fallback: string | null): string | null {
  if (value === undefined) return fallback;
  if (value === null) return null;
  return requireString(value, "prompt", 64);
}

function requireAlgorithms(value: unknown): readonly IdTokenAlgorithm[] {
  if (value === undefined) return Object.freeze(["RS256"] as const);
  if (
    !Array.isArray(value) ||
    value.length === 0 ||
    !value.every((a) => ID_TOKEN_ALGORITHMS.some((known) => known === a))
  ) {
    throw new InvalidArgumentError(`algorithms must list ${ID_TOKEN_ALGORITHMS.join(" or ")}`);
  }
  return Object.freeze(ID_TOKEN_ALGORITHMS.filter((a) => value.includes(a)));
}

/** True for `true` and the string forms some providers send. */
function claimTrue(value: unknown): boolean {
  return value === true || value === "true" || value === 1 || value === "1";
}

const emailClaim = (claims: Record<string, unknown>): string | null =>
  typeof claims["email"] === "string" && claims["email"].length > 0 ? claims["email"] : null;

interface CommonOptions {
  /** Default: the kind (`microsoft`, `google`). Required for `oidcProvider`. */
  id?: string;
  clientId: string;
  /** Kept inside identkit and sent only to the token endpoint. */
  clientSecret: string;
  redirectUri: string;
  /** Default `["openid", "email", "profile"]`. Must include `openid`. */
  scopes?: string[];
  /**
   * Audiences besides the client id that you trust in an ID token. Default none: a token
   * with another audience is refused (OpenID Connect Core 3.1.3.7). With several audiences,
   * `azp` must still be the client id.
   */
  extraAudiences?: string[];
}

function register(
  options: CommonOptions & { id: string },
  kind: OidcProviderKind,
  endpoints: { authorizationEndpoint: string; tokenEndpoint: string; jwksUri: string },
  internals: Omit<ProviderInternals, "extraAudiences">,
): OidcProvider {
  if (typeof options.id !== "string" || !PROVIDER_ID.test(options.id)) {
    throw new InvalidArgumentError("provider id must match [a-z0-9][a-z0-9_-]{0,63}");
  }
  const provider: OidcProvider = Object.freeze({
    id: options.id,
    kind,
    clientId: requireString(options.clientId, "clientId", 512),
    redirectUri: requireUrl(options.redirectUri, "redirectUri"),
    authorizationEndpoint: requireUrl(endpoints.authorizationEndpoint, "authorizationEndpoint"),
    tokenEndpoint: requireUrl(endpoints.tokenEndpoint, "tokenEndpoint"),
    jwksUri: requireUrl(endpoints.jwksUri, "jwksUri"),
    scopes: requireScopes(options.scopes),
  });
  requireString(internals.clientSecret, "clientSecret", 4096);
  const extra = options.extraAudiences;
  if (
    extra !== undefined &&
    (!Array.isArray(extra) || !extra.every((a) => typeof a === "string" && a.length > 0))
  ) {
    throw new InvalidArgumentError("extraAudiences must be non-empty strings");
  }
  registry.set(provider, { ...internals, extraAudiences: new Set(extra ?? []) });
  return provider;
}

export interface MicrosoftProviderOptions extends CommonOptions {
  /**
   * The authority: `common` (default: work, school and personal accounts), `organizations`
   * (work and school only), `consumers` (personal only) or a tenant id (that tenant only).
   */
  tenant?: string;
  /** If set, only these tenant ids may sign in at all. */
  allowedTenants?: string[];
  /**
   * Treat `preferred_username` as a verified address when the token does not mark `email` as
   * domain-verified (`xms_edov`). Default false. See the README for when this is sound. Never
   * applies to a guest account.
   */
  upnAsAddress?: boolean;
  /**
   * Let a guest account (a user homed in another tenant or at another identity provider, signed
   * in to the authority tenant) bind by its `email` with `xms_edov` true. Default false: a guest
   * never binds by address. A guest with a link (for example an imported one) signs in either way.
   * A token with an `idp` that identkit cannot classify (`unclassified_idp`) is treated like a
   * guest's: this option lets it bind by the same rule. Exception: with the optional claim `acct`
   * 0, such a token binds by `email` with `xms_edov` true also without this option (see the
   * README, binding rule 3). An invited personal Microsoft account (`idp` `live.com`,
   * `Microsoft account` or the consumer tenant) never binds, also with this option
   * (`consumer_tenant`).
   */
  allowGuests?: boolean;
  /** Default `select_account`; null sends no prompt. */
  prompt?: string | null;
}

/**
 * Microsoft Entra ID (v2.0 endpoint). The link key is the tenant id and object id (`tid`,
 * `oid`); the issuer must be the token's own tenant issuer.
 */
export function microsoftProvider(options: MicrosoftProviderOptions): OidcProvider {
  const tenant = options.tenant ?? "common";
  const named = tenant === "common" || tenant === "organizations" || tenant === "consumers";
  if (!named && !isGuid(tenant)) {
    throw new InvalidArgumentError("tenant must be common, organizations, consumers or a GUID");
  }
  const authority = named ? tenant : tenant.toLowerCase();
  let allowed: Set<string> | null = null;
  if (options.allowedTenants !== undefined) {
    if (!Array.isArray(options.allowedTenants) || !options.allowedTenants.every(isGuid)) {
      throw new InvalidArgumentError("allowedTenants must be tenant ids (GUIDs)");
    }
    allowed = new Set(options.allowedTenants.map((t) => t.toLowerCase()));
  }
  const upnAsAddress = options.upnAsAddress ?? false;
  if (typeof upnAsAddress !== "boolean") {
    throw new InvalidArgumentError("upnAsAddress must be a boolean");
  }
  const allowGuests = options.allowGuests ?? false;
  if (typeof allowGuests !== "boolean") {
    throw new InvalidArgumentError("allowGuests must be a boolean");
  }
  const base = `${MICROSOFT_HOST}/${authority}`;
  return register(
    { ...options, id: options.id ?? "microsoft" },
    "microsoft",
    {
      authorizationEndpoint: `${base}/oauth2/v2.0/authorize`,
      tokenEndpoint: `${base}/oauth2/v2.0/token`,
      jwksUri: `${base}/discovery/v2.0/keys`,
    },
    {
      clientSecret: options.clientSecret,
      linkIssuer: null,
      tokenEndpointAuthMethod: "client_secret_post",
      algorithms: Object.freeze(["RS256"] as const),
      prompt: requirePrompt(options.prompt, "select_account"),
      identify(claims) {
        const tid = claims["tid"];
        const oid = claims["oid"];
        // The multi-tenant endpoints sign for every tenant: the issuer must be the token's own.
        if (!isGuid(tid) || claims["iss"] !== microsoftIssuer(tid) || !isGuid(oid)) {
          return { status: "invalid" };
        }
        const tenantId = tid.toLowerCase();
        const consumer = tenantId === MICROSOFT_CONSUMER_TENANT_ID;
        const authorityAllows =
          authority === "common" ||
          (authority === "organizations" && !consumer) ||
          (authority === "consumers" && consumer) ||
          authority === tenantId;
        if (!authorityAllows || (allowed !== null && !allowed.has(tenantId))) {
          return { status: "organization_not_allowed" };
        }
        let address: ProviderIdentity["address"];
        const email = emailClaim(claims);
        const upn = claims["preferred_username"];
        const membership = microsoftMembership(claims, tenantId);
        // A personal account never binds, also when invited as a guest into a work tenant and
        // also with acct 0. This check comes first.
        if (consumer || isPersonalMicrosoftIdp(claims["idp"])) {
          address = { ok: false, reason: "consumer_tenant" };
        } else if (membership === "guest" && !allowGuests) {
          address = { ok: false, reason: "guest_account" };
        } else if (membership === "unclassified" && !allowGuests) {
          address = { ok: false, reason: "unclassified_idp" };
        } else if (email !== null && claimTrue(claims["xms_edov"])) {
          address = { ok: true, email };
        } else if (
          // Only a plain member binds by preferred_username: never a guest, an unclassified idp,
          // or an unclassified idp that acct 0 admits.
          membership === "member" &&
          upnAsAddress &&
          typeof upn === "string" &&
          upn.includes("@")
        ) {
          address = { ok: true, email: upn };
        } else {
          address = { ok: false, reason: "unverified_address" };
        }
        const objectId = oid.toLowerCase();
        return {
          status: "ok",
          identity: {
            kind: "microsoft",
            linkKey: linkKeyOf("microsoft", tenantId, objectId),
            issuer: microsoftIssuer(tenantId),
            subject: objectId,
            tenantId,
            address,
          },
        };
      },
    },
  );
}

/**
 * `idp` values of users homed at an identity provider outside Microsoft Entra: Google, Facebook
 * and email one-time passcode, and users of another Entra tenant. They come from the Identities
 * values on Microsoft's B2B user properties page
 * (https://learn.microsoft.com/en-us/entra/external-id/user-properties), which lists
 * `google.com`, `facebook.com`, `mail` and `ExternalAzureAD`. That the `idp` claim carries the
 * same value is identkit's inference. Compared after trimming whitespace and lower-casing (which
 * also folds some non-ASCII letters, for example U+212A to `k`): a match makes the subject a
 * guest, also with `acct` 0, so a wider match can only refuse more.
 */
const EXTERNAL_GUEST_IDPS: ReadonlySet<string> = new Set([
  "google.com",
  "facebook.com",
  "mail",
  "externalazuread",
]);

/** The two Microsoft STS URI shapes that identkit recognises in `idp`, as prefix and suffix. */
const STS_SHAPES: readonly (readonly [string, string])[] = [
  ["https://sts.windows.net/", "/"],
  ["https://login.microsoftonline.com/", "/v2.0"],
];

/**
 * The tenant id (lower case) of an `idp` that is exactly a Microsoft STS URI:
 * `https://sts.windows.net/{tenant id}/` or `https://login.microsoftonline.com/{tenant id}/v2.0`.
 * Prefix and suffix must match byte for byte. Only the tenant id is compared without regard to
 * case: a GUID's hex digits carry no case, and Microsoft sends `tid` in lower case. Anything else
 * (userinfo, a port, another or look-alike host, dot segments, backslashes, whitespace, a query
 * or fragment, another path) returns null.
 */
function stsTenantOf(idp: string): string | null {
  for (const [prefix, suffix] of STS_SHAPES) {
    if (
      idp.length === prefix.length + 36 + suffix.length &&
      idp.startsWith(prefix) &&
      idp.endsWith(suffix)
    ) {
      const tenant = idp.slice(prefix.length, prefix.length + 36);
      return isGuid(tenant) ? tenant.toLowerCase() : null;
    }
  }
  return null;
}

/**
 * How identkit classifies the subject of a Microsoft token. The caller checks personal accounts
 * before this.
 *
 * - `member`: a member of the token's tenant. May bind by `email` with `xms_edov` true, or with
 *   `upnAsAddress` by `preferred_username`.
 * - `guest`: a guest. Binds only with `allowGuests`, and only by `email` with `xms_edov` true.
 * - `unclassified`: `idp` has a form identkit cannot classify. Refused like a guest (fail closed),
 *   with its own reason; with `allowGuests` it binds like a guest.
 * - `acct_member`: an unclassified `idp`, but `acct` is 0. Binds only by `email` with `xms_edov`
 *   true, never by `preferred_username`.
 *
 * Order:
 * 1. `acct` 1 (number or string): guest.
 * 2. `idp` exactly an STS URI (see `stsTenantOf`) of another tenant: guest, also with `acct` 0.
 * 3. `idp` absent or equal to `iss`, or exactly an STS URI of the token's own tenant: member.
 *    Microsoft's ID token reference: `idp` "is identical to the value of the issuer claim unless
 *    the user account isn't in the same tenant as the issuer - guests, for instance"; a missing
 *    `idp` means `iss`.
 * 4. `idp` `google.com`, `facebook.com`, `mail` or `ExternalAzureAD` (trimmed, case ignored):
 *    guest, also with `acct` 0. See `EXTERNAL_GUEST_IDPS`.
 * 5. Any other `idp`: `acct_member` if `acct` is 0 (number or string), else unclassified.
 *
 * `acct`: Microsoft's optional claims reference
 * (https://learn.microsoft.com/en-us/entra/identity-platform/optional-claims-reference, claim
 * `acct`): "If the user is a member of the tenant, the value is `0`. If they're a guest, the value
 * is `1`." Any other value (for example 2 or `true`) is not documented, so identkit ignores it.
 * `acct` 0 never overrides a positive guest signal: Microsoft also gives userType Member to
 * "external members", users homed in another tenant or at another identity provider. So `acct` 0
 * only admits an `idp` that identkit cannot classify (for example a member of a federated domain,
 * whose `idp` Microsoft does not document), and only by a domain-verified address.
 */
function microsoftMembership(
  claims: Record<string, unknown>,
  tenantId: string,
): "member" | "guest" | "unclassified" | "acct_member" {
  const acct = claims["acct"];
  if (acct === 1 || acct === "1") return "guest";
  const idp = claims["idp"];
  if (idp === undefined || idp === claims["iss"]) return "member";
  const stsTenant = typeof idp === "string" ? stsTenantOf(idp) : null;
  if (stsTenant !== null) return stsTenant === tenantId ? "member" : "guest";
  if (typeof idp === "string" && EXTERNAL_GUEST_IDPS.has(idp.trim().toLowerCase())) return "guest";
  return acct === 0 || acct === "0" ? "acct_member" : "unclassified";
}

/**
 * True if `idp` names a Microsoft personal account: `live.com` (any case, also as a URL with a
 * host under `live.com`) or a Microsoft STS URI of the consumer tenant. Microsoft documents both
 * for a personal account invited as a guest. `Microsoft account`, the Identities value of such a
 * user on Microsoft's B2B user properties page, counts too (inference, it only refuses more).
 */
function isPersonalMicrosoftIdp(idp: unknown): boolean {
  if (typeof idp !== "string") return false;
  const plain = idp.trim().toLowerCase();
  if (plain === "live.com" || plain === "microsoft account") return true;
  let url: URL;
  try {
    url = new URL(plain);
  } catch {
    return false;
  }
  if (url.hostname === "live.com" || url.hostname.endsWith(".live.com")) return true;
  const stsHost =
    url.hostname === "sts.windows.net" || url.hostname === "login.microsoftonline.com";
  return stsHost && url.pathname.split("/")[1] === MICROSOFT_CONSUMER_TENANT_ID;
}

export interface GoogleProviderOptions extends CommonOptions {
  /** If set, only accounts of these Google Workspace domains (`hd` claim) may sign in. */
  hostedDomains?: string[];
  /**
   * Bind a verified address that Google does not host (not `@gmail.com`, and no `hd` claim of
   * the address's domain). Default false. Risk: Google verified such an address once, so a former
   * holder of the mailbox can sign in to the identkit account of its current owner.
   */
  trustUnhostedVerifiedEmail?: boolean;
  /** Default none; for example `select_account`. */
  prompt?: string | null;
}

/**
 * True if Google hosts the address and so is authoritative for it: a `@gmail.com` address, or a
 * Google Workspace account (`hd` claim) of the address's own domain. Google's guide
 * (https://developers.google.com/identity/gsi/web/guides/verify-google-id-token): "`email_verified`
 * is true and `hd` is set, this is a Google Workspace account", and "When `email` does not contain
 * a `@gmail.com` suffix and `hd` is absent, Google is not authoritative". identkit is stricter:
 * `hd` must equal the address's domain, so a Workspace account binds only addresses of its own
 * domain; a user on a secondary domain is refused if Google reports another domain in `hd`.
 * `googlemail.com` does not count: Google does not name it there.
 */
function googleHostsAddress(email: string, hd: unknown): boolean {
  const at = email.lastIndexOf("@");
  if (at < 0) return false;
  const domain = email.slice(at + 1).toLowerCase();
  if (domain === "gmail.com") return true;
  return typeof hd === "string" && hd.toLowerCase() === domain;
}

/** Google. The link key is the subject (`sub`), which Google keeps for the life of the account. */
export function googleProvider(options: GoogleProviderOptions): OidcProvider {
  let domains: Set<string> | null = null;
  if (options.hostedDomains !== undefined) {
    if (
      !Array.isArray(options.hostedDomains) ||
      !options.hostedDomains.every((d) => typeof d === "string" && d.length > 0)
    ) {
      throw new InvalidArgumentError("hostedDomains must be domain names");
    }
    domains = new Set(options.hostedDomains.map((d) => d.toLowerCase()));
  }
  const trustUnhosted = options.trustUnhostedVerifiedEmail ?? false;
  if (typeof trustUnhosted !== "boolean") {
    throw new InvalidArgumentError("trustUnhostedVerifiedEmail must be a boolean");
  }
  return register(
    { ...options, id: options.id ?? "google" },
    "google",
    {
      authorizationEndpoint: "https://accounts.google.com/o/oauth2/v2/auth",
      tokenEndpoint: "https://oauth2.googleapis.com/token",
      jwksUri: "https://www.googleapis.com/oauth2/v3/certs",
    },
    {
      clientSecret: options.clientSecret,
      linkIssuer: null,
      tokenEndpointAuthMethod: "client_secret_post",
      algorithms: Object.freeze(["RS256"] as const),
      prompt: requirePrompt(options.prompt, null),
      identify(claims) {
        const iss = claims["iss"];
        const sub = claims["sub"];
        // Google documents both forms of its issuer.
        if ((iss !== GOOGLE_ISSUER && iss !== "accounts.google.com") || !isValidSubject(sub)) {
          return { status: "invalid" };
        }
        const hd = claims["hd"];
        if (domains !== null && !(typeof hd === "string" && domains.has(hd.toLowerCase()))) {
          return { status: "organization_not_allowed" };
        }
        const email = emailClaim(claims);
        let address: ProviderIdentity["address"];
        if (email === null || !claimTrue(claims["email_verified"])) {
          address = { ok: false, reason: "unverified_address" };
        } else if (trustUnhosted || googleHostsAddress(email, hd)) {
          address = { ok: true, email };
        } else {
          address = { ok: false, reason: "unhosted_address" };
        }
        return {
          status: "ok",
          identity: {
            kind: "google",
            linkKey: linkKeyOf("google", sub),
            issuer: GOOGLE_ISSUER,
            subject: sub,
            tenantId: null,
            address,
          },
        };
      },
    },
  );
}

export interface GenericOidcProviderOptions extends CommonOptions {
  id: string;
  /** Must equal the `iss` claim of the provider's ID tokens exactly. */
  issuer: string;
  authorizationEndpoint: string;
  tokenEndpoint: string;
  jwksUri: string;
  /** Default `client_secret_basic`, the OpenID Connect default. */
  tokenEndpointAuthMethod?: "client_secret_basic" | "client_secret_post";
  /** Accepted ID token algorithms. Default `["RS256"]`. */
  algorithms?: IdTokenAlgorithm[];
  /** Default none. */
  prompt?: string | null;
}

/**
 * Any OpenID Connect provider with explicit endpoints (no discovery request). The link key is
 * the issuer and subject. An address binds only with `email_verified` true.
 */
export function oidcProvider(options: GenericOidcProviderOptions): OidcProvider {
  const issuer = requireUrl(options.issuer, "issuer");
  const auth = options.tokenEndpointAuthMethod ?? "client_secret_basic";
  if (auth !== "client_secret_basic" && auth !== "client_secret_post") {
    throw new InvalidArgumentError("tokenEndpointAuthMethod must be client_secret_basic or _post");
  }
  return register(
    options,
    "oidc",
    {
      authorizationEndpoint: options.authorizationEndpoint,
      tokenEndpoint: options.tokenEndpoint,
      jwksUri: options.jwksUri,
    },
    {
      clientSecret: options.clientSecret,
      linkIssuer: issuer,
      tokenEndpointAuthMethod: auth,
      algorithms: requireAlgorithms(options.algorithms),
      prompt: requirePrompt(options.prompt, null),
      identify(claims) {
        const sub = claims["sub"];
        if (claims["iss"] !== issuer || !isValidSubject(sub)) return { status: "invalid" };
        const email = emailClaim(claims);
        return {
          status: "ok",
          identity: {
            kind: "oidc",
            linkKey: linkKeyOf("oidc", issuer, sub),
            issuer,
            subject: sub,
            tenantId: null,
            address:
              email !== null && claimTrue(claims["email_verified"])
                ? { ok: true, email }
                : { ok: false, reason: "unverified_address" },
          },
        };
      },
    },
  );
}
