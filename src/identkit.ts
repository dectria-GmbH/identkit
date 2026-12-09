import type { AccountView } from "./account-view.js";
import { createAccounts, type Accounts } from "./accounts.js";
import {
  createAgents,
  parseAgentOptions,
  unconfiguredAgents,
  type AgentOptions,
  type Agents,
} from "./agents.js";
import {
  createApiTokens,
  unconfiguredApiTokens,
  type ApiTokenOptions,
  type ApiTokens,
} from "./api-tokens.js";
import { createApprovals, type Approvals } from "./approvals.js";
import type { AuditSink } from "./audit.js";
import { systemClock, type Clock } from "./clock.js";
import { parseConfig, signInPolicySchema, type SignInPolicy } from "./config.js";
import { createEmitter, type Context, type MailSender } from "./context.js";
import type { SecretHasher } from "./crypto.js";
import {
  createDevices,
  parseDeviceOptions,
  unconfiguredDevices,
  type DeviceOptions,
  type Devices,
} from "./devices.js";
import { createEmailSignIn, type EmailSignIn } from "./email-sign-in.js";
import { createOtpEngine } from "./email-otp.js";
import {
  createIdentityVerification,
  type IdentityVerification,
  type IdentityVerificationAdapter,
} from "./identity-verification.js";
import { parseInvitationOptions, type InvitationOptions } from "./invitation-records.js";
import { createInvitations, unconfiguredInvitations, type Invitations } from "./invitations.js";
import { createPasskeyCore } from "./passkey-core.js";
import { parseSignInLinkOptions, type SignInLinkOptions } from "./sign-in-links.js";
import {
  createSendLimits,
  parseSendLimitOptions,
  type SendLimitOptions,
  type SendLimits,
} from "./send-limits.js";
import { createPasskeys, type Passkeys } from "./passkeys.js";
import {
  createRecoveryCodes,
  noRecoveryCodeCleanup,
  parseRecoveryCodeOptions,
  unconfiguredRecoveryCodes,
  type RecoveryCodeOptions,
  type RecoveryCodes,
} from "./recovery-codes.js";
import { InvalidArgumentError, NotConfiguredError } from "./errors.js";
import { createJwt, unconfiguredJwt, type Jwt, type JwtOptions } from "./jwt.js";
import { createOAuth, unconfiguredOAuth, type OAuth, type OAuthOptions } from "./oauth/index.js";
import { parseOAuthOptions, prefixesOverlap } from "./oauth/options.js";
import { createOidc, unconfiguredOidc, type Oidc, type OidcOptions } from "./oidc.js";
import type { SecretSealer } from "./sealer.js";
import { createSessions, type AllSessionsRevokedHook, type Sessions } from "./sessions.js";
import { createStepUp, type StepUp } from "./step-up.js";
import type { IdentkitStore } from "./storage/types.js";
import { createTotp, createTotpEngine, type Totp } from "./totp.js";

export interface IdentkitOptions {
  /** Validated with `identkitConfigSchema`. Every time and limit value is required. */
  config: unknown;
  store: IdentkitStore;
  hasher: SecretHasher;
  mail: MailSender;
  audit: AuditSink;
  /**
   * The operator policy, or a function that returns the current one. A function is called
   * on every policy-dependent call, so a policy change applies at once.
   */
  policy: SignInPolicy | (() => SignInPolicy | Promise<SignInPolicy>);
  /**
   * Required. Decides whether an account is privileged. A privileged account always needs a
   * second factor after a first-factor sign-in, whatever the policy's `secondFactor` says, and is
   * refused a session if it has none. Pass `() => false` if no account is privileged.
   * Called on every sign-in by e-mail code, sign-in link, invitation accept and external
   * provider; if it throws, the sign-in fails. Not called while the
   * policy sets `privilegedSecondFactor: "as_policy"`.
   */
  isPrivilegedAccount: (account: AccountView) => boolean | Promise<boolean>;
  /**
   * Encrypts TOTP secrets at rest. Required for every TOTP call; without it they throw
   * `NotConfiguredError`.
   */
  sealer?: SecretSealer;
  clock?: Clock;
  identityVerification?: IdentityVerificationAdapter;
  /**
   * Called after every `sessions.revokeAll`, also when accounts, passkeys or TOTP call it (for
   * example on a disable, a new passkey or a TOTP removal), and also when no session was live.
   * Use it to end sessions that your application keeps itself. It runs last: after the
   * revocation, the calling operation's own writes and its audit events. It runs also when the
   * audit sink throws on those events; the sink's first error then goes up after it. If it
   * throws, the calling operation throws `AllSessionsRevokedHookError` (with the sink's error as
   * `auditError`, if any); everything identkit does is done by then and the operation's writes
   * stand. An operation that identkit rolled back throws `OperationRolledBackError` instead,
   * with `hookFailed` true. Re-run the hook with
   * `sessions.revokeAll(error.accountId, error.revokeAllOptions)`. Make it idempotent.
   */
  onAllSessionsRevoked?: AllSessionsRevokedHook;
  /**
   * Sign-in through external OpenID Connect providers. Needs the config section `oidc`, a
   * `sealer` and a store with `oidcLinks`; `createIdentkit` throws `NotConfiguredError` if one
   * is missing. Without this option, every `identkit.oidc` call throws `NotConfiguredError`.
   *
   * Deploy this release to every instance before you set it, and finish a gradual deployment
   * first: an identkit release without OIDC sign-in (any release before this one) cannot read
   * the sessions of an OIDC sign-in and fails them. A rollback to such a release after the
   * first OIDC sign-in fails those sessions too.
   */
  oidc?: OidcOptions;
  /**
   * Personal API tokens. Needs a store with `apiTokens`; `createIdentkit` throws
   * `NotConfiguredError` if it is missing, and `InvalidArgumentError` for invalid options.
   * Without this option, every `identkit.apiTokens` call throws `NotConfiguredError`.
   */
  apiTokens?: ApiTokenOptions;
  /**
   * The OAuth authorization server for MCP clients. Needs a `sealer` and a store with `oauth`;
   * `createIdentkit` throws `NotConfiguredError` if one is missing, and `InvalidArgumentError`
   * for invalid options or a prefix that overlaps `apiTokens.prefix`. Without this option,
   * every `identkit.oauth` call throws `NotConfiguredError`.
   */
  oauth?: OAuthOptions;
  /**
   * JWT issuance for third-party verifiers. `createIdentkit` throws `InvalidArgumentError` for
   * invalid options. Without this option, every `identkit.jwt` call throws `NotConfiguredError`.
   */
  jwt?: JwtOptions;
  /**
   * Device sessions: long-lived bearer credentials for apps on phones and other devices. Needs a
   * store with `deviceSessions`; `createIdentkit` throws `NotConfiguredError` if it is missing,
   * and `InvalidArgumentError` for invalid options or a prefix that overlaps `apiTokens.prefix`
   * or an OAuth prefix. Without this option, every `identkit.devices` call throws
   * `NotConfiguredError`.
   *
   * Apply the migrations (PostgreSQL 0007, D1 0005) before you deploy this release. A rollback
   * of the code to an earlier release leaves device sessions unusable, never usable as
   * interactive sessions.
   */
  devices?: DeviceOptions;
  /**
   * Delegated agents: identities that act for an account with their own token and scopes. Needs
   * a store with `agents`; `createIdentkit` throws `NotConfiguredError` if it is missing, and
   * `InvalidArgumentError` for invalid options or a prefix that overlaps `apiTokens.prefix`, an
   * OAuth prefix or the device session prefix. Without this option, every `identkit.agents`
   * call throws `NotConfiguredError`.
   *
   * Apply the migrations (PostgreSQL 0008, D1 0006) before you deploy this release.
   */
  agents?: AgentOptions;
  /**
   * Limits on the mails identkit sends. Every value has a default: sign-in mails (codes and
   * links) are limited to 30 per `clientKey` per 15 minutes, 10 per address per hour and 3 per
   * address and `clientKey` per hour. `createIdentkit` throws `InvalidArgumentError` for
   * invalid options.
   *
   * Apply all migrations (PostgreSQL up to 0012, D1 up to 0009) before you deploy.
   */
  sendLimits?: SendLimitOptions;
  /**
   * Invitations: an administrator invites an address, identkit mails a single-use link, and its
   * accept creates the account or asks the person to sign in first. Needs a store with
   * `invitations` and `mail.sendInvitation`; `createIdentkit` throws `NotConfiguredError` if one
   * is missing, and `InvalidArgumentError` for invalid options. Without this option, every
   * `identkit.invitations` call throws `NotConfiguredError`.
   *
   * Apply the migrations (PostgreSQL 0010 and 0011, D1 0008) before you deploy this release.
   */
  invitations?: InvitationOptions;
  /**
   * Single-use sign-in links by e-mail, next to codes. Needs `mail.sendSignInLink`;
   * `createIdentkit` throws `NotConfiguredError` if it is missing, and `InvalidArgumentError`
   * for invalid options. Without this option, `requestLink`, `inspectLink` and `redeemLink`
   * throw `NotConfiguredError`. Deploy this release to every instance before you set it.
   */
  signInLinks?: SignInLinkOptions;
  /**
   * Recovery codes: single-use codes that, with a proven first factor, yield a passkey
   * enrollment token. Needs the config section `recoveryCodes` and a store with
   * `recoveryCodes`; `createIdentkit` throws `NotConfiguredError` if one is missing, and
   * `InvalidArgumentError` without a `notify` function. Without this option, every
   * `identkit.recoveryCodes` call throws `NotConfiguredError`, and a factor removal does not
   * touch the recovery code table.
   *
   * Apply the migrations (PostgreSQL 0013, D1 0010) before you deploy with this option.
   */
  recoveryCodes?: RecoveryCodeOptions;
}

export interface Identkit {
  emailSignIn: EmailSignIn;
  passkeys: Passkeys;
  stepUp: StepUp;
  sessions: Sessions;
  approvals: Approvals;
  totp: Totp;
  accounts: Accounts;
  identityVerification: IdentityVerification;
  oidc: Oidc;
  apiTokens: ApiTokens;
  oauth: OAuth;
  jwt: Jwt;
  devices: Devices;
  agents: Agents;
  sendLimits: SendLimits;
  invitations: Invitations;
  recoveryCodes: RecoveryCodes;
}

export function createIdentkit(options: IdentkitOptions): Identkit {
  const config = parseConfig(options.config);
  const clock = options.clock ?? systemClock;
  const policySource = options.policy;
  if (typeof policySource !== "function") {
    const policy = signInPolicySchema.parse(policySource);
    const usesTotp =
      policy.secondFactorMethods.includes("totp") ||
      policy.stepUpMethods.includes("totp") ||
      policy.approvalEvidenceLevels.includes("code-confirmation");
    if (usesTotp && !options.sealer) throw new NotConfiguredError("sealer");
  }
  const isPrivileged = options.isPrivilegedAccount;
  if (typeof isPrivileged !== "function") {
    throw new TypeError("isPrivilegedAccount is required: pass () => false if no account is");
  }

  // Required since 0.6.0 (the attempt budget of e-mail codes counts in it). A store of an
  // earlier release that is used without types lacks it.
  const windowCounts: unknown = options.store.windowCounts;
  if (windowCounts === undefined) throw new NotConfiguredError("store.windowCounts");

  const ctx: Context = {
    config,
    store: options.store,
    hasher: options.hasher,
    clock,
    mail: options.mail,
    identityVerification: options.identityVerification ?? null,
    sealer: options.sealer ?? null,
    // Strict: a hook that returns no boolean (for example a missing `return`) is a bug that
    // would make every account non-privileged, so it fails the sign-in instead.
    isPrivilegedAccount: async (account) => {
      const result: unknown = await isPrivileged(account);
      if (typeof result !== "boolean") {
        throw new TypeError("isPrivilegedAccount must return a boolean");
      }
      return result;
    },
    getPolicy: async () =>
      signInPolicySchema.parse(
        typeof policySource === "function" ? await policySource() : policySource,
      ),
    emit: createEmitter(options.audit, clock),
  };

  const invitationSettings = options.invitations
    ? parseInvitationOptions(options.invitations)
    : null;
  const { sendLimits, clientLimit, addressLimit, invitationLimit } = createSendLimits(
    ctx,
    parseSendLimitOptions(options.sendLimits),
  );
  const otp = createOtpEngine(ctx, addressLimit);
  const onAllSessionsRevoked = options.onAllSessionsRevoked ?? null;
  if (onAllSessionsRevoked !== null && typeof onAllSessionsRevoked !== "function") {
    throw new TypeError("onAllSessionsRevoked must be a function");
  }
  const apiTokenPrefixes =
    options.apiTokens?.prefix === undefined ? [] : [options.apiTokens.prefix];
  const oauthPrefixes = options.oauth
    ? Object.values(parseOAuthOptions(options.oauth).prefixes)
    : [];
  if (oauthPrefixes.some((p) => apiTokenPrefixes.some((api) => prefixesOverlap([p, api])))) {
    throw new InvalidArgumentError("oauth: prefixes must not overlap apiTokens.prefix");
  }
  // Checked before the sessions, which need `endOnCredentialChange`.
  const deviceSettings = options.devices ? parseDeviceOptions(options.devices) : null;
  const devicePrefixes = deviceSettings ? [deviceSettings.prefix] : [];
  if (deviceSettings) {
    const others = [...apiTokenPrefixes, ...oauthPrefixes];
    if (others.some((other) => prefixesOverlap([deviceSettings.prefix, other]))) {
      throw new InvalidArgumentError(
        "devices: prefix must not overlap apiTokens.prefix or an OAuth prefix",
      );
    }
  }
  const agentSettings = options.agents ? parseAgentOptions(options.agents) : null;
  if (agentSettings) {
    const others = [...apiTokenPrefixes, ...oauthPrefixes, ...devicePrefixes];
    if (others.some((other) => prefixesOverlap([agentSettings.prefix, other]))) {
      throw new InvalidArgumentError(
        "agents: prefix must not overlap apiTokens.prefix, an OAuth prefix or devices.prefix",
      );
    }
  }
  const { sessions, internals } = createSessions(ctx, onAllSessionsRevoked, {
    endDevicesOnCredentialChange: deviceSettings?.endOnCredentialChange ?? true,
  });
  const core = createPasskeyCore(ctx);
  const totpEngine = createTotpEngine(ctx);
  // Checked here, so invalid options fail at `createIdentkit`, not at the first call.
  const apiTokens = options.apiTokens ? createApiTokens(ctx, options.apiTokens) : null;
  const foreignPrefixes = [
    ...apiTokenPrefixes,
    ...devicePrefixes,
    ...(agentSettings ? [agentSettings.prefix] : []),
  ];
  const oauth = options.oauth ? createOAuth(ctx, options.oauth, foreignPrefixes) : null;
  const devices = deviceSettings ? createDevices(ctx, internals, deviceSettings) : null;
  const agents = agentSettings ? createAgents(ctx, sessions, agentSettings) : null;
  const signInLinks = options.signInLinks ? parseSignInLinkOptions(options.signInLinks) : null;
  if (signInLinks && !ctx.mail.sendSignInLink) {
    throw new NotConfiguredError("mail.sendSignInLink");
  }
  const invitations = invitationSettings
    ? createInvitations(ctx, internals, invitationLimit, invitationSettings)
    : null;
  const recovery = options.recoveryCodes
    ? createRecoveryCodes(ctx, sessions, internals, parseRecoveryCodeOptions(options.recoveryCodes))
    : null;
  const factorHooks = recovery?.factorHooks ?? noRecoveryCodeCleanup;
  const jwt = options.jwt
    ? createJwt(ctx, internals, options.jwt, devices?.internals ?? null, agents?.internals ?? null)
    : null;

  return {
    emailSignIn: createEmailSignIn(ctx, otp, internals, {
      clientLimit,
      invitations: invitations ? (ctx.store.invitations ?? null) : null,
      signInLinks,
    }),
    passkeys: createPasskeys(ctx, core, sessions, internals, factorHooks),
    stepUp: createStepUp(ctx, otp, core, totpEngine, internals),
    sessions,
    approvals: createApprovals(ctx, core, totpEngine, internals),
    totp: createTotp(ctx, totpEngine, sessions, internals, factorHooks),
    accounts: createAccounts(ctx, (accountId) => internals.revokeAllDeferringHook(accountId)),
    identityVerification: createIdentityVerification(ctx),
    oidc: options.oidc ? createOidc(ctx, internals, options.oidc) : unconfiguredOidc(),
    apiTokens: apiTokens ?? unconfiguredApiTokens(),
    oauth: oauth ?? unconfiguredOAuth(),
    jwt: jwt ?? unconfiguredJwt(),
    devices: devices?.devices ?? unconfiguredDevices(),
    agents: agents?.agents ?? unconfiguredAgents(),
    sendLimits,
    invitations: invitations ?? unconfiguredInvitations(),
    recoveryCodes: recovery?.recoveryCodes ?? unconfiguredRecoveryCodes(),
  };
}
