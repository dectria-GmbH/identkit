/**
 * Security-relevant events. Events never carry a code, token, token digest, challenge, key, TOTP
 * secret, sealed secret, provisioning URI, e-mail address, ID token or provider subject.
 * `addressDigest` is a keyed hash of the normalized address, so a consumer can correlate events
 * for one address without identkit writing the address itself.
 *
 * OAuth events never carry a client secret, authorization code, access or refresh token, the
 * digest of one of them, a client name (attacker-chosen text), a redirect URI, a `state`, a code
 * challenge or a raw address key. For `oauth.registration_refused`, `addressDigest` is a keyed
 * hash of the `addressKey` passed to `oauth.register`.
 *
 * `jwt.issued` never carries the token, its signature or its custom claims.
 *
 * Device session events never carry a token, a proof challenge or signature, the device's public
 * key, its name or its platform.
 *
 * Agent events never carry a token, its digest, the agent's name or its `ref`.
 *
 * Invitation events never carry a token, its digest, the address, the display name or the `ref`.
 *
 * Recovery code events never carry a code or its digest.
 */
export type AuditEventType =
  | "otp.sent"
  | "otp.send_refused"
  | "otp.send_failed"
  | "otp.verified"
  | "otp.verify_failed"
  | "otp.locked"
  | "otp.client_locked"
  | "address.locked"
  | "address.attempts_exhausted"
  | "lockout.released"
  | "account.created"
  | "account.disabled"
  | "session.created"
  | "session.rotated"
  | "session.revoked"
  | "session.expired"
  | "second_factor.required"
  | "second_factor.unavailable"
  | "step_up.granted"
  | "step_up.failed"
  | "passkey.registered"
  | "passkey.registration_failed"
  | "passkey.removed"
  | "passkey.sign_in_failed"
  | "passkey.counter_regression"
  | "approval.challenge_created"
  | "approval.verified"
  | "approval.code_confirmation_recorded"
  | "approval.failed"
  | "totp.enrolment_started"
  | "totp.enrolled"
  | "totp.enrolment_failed"
  | "totp.verified"
  | "totp.verify_failed"
  | "totp.locked"
  | "totp.removed"
  | "totp.resealed"
  | "enrollment.issued"
  | "enrollment.used"
  | "enrollment.revoked"
  | "identity_verification.started"
  | "identity_verification.completed"
  | "identity_verification.failed"
  | "identity_verification.expired"
  | "identity_verification.person_conflict"
  | "oidc.signed_in"
  | "oidc.sign_in_failed"
  | "oidc.binding_refused"
  | "oidc.link_created"
  | "oidc.link_imported"
  | "oidc.link_removed"
  | "api_token.created"
  | "api_token.imported"
  | "api_token.revoked"
  | "api_token.used"
  | "oauth.client_registered"
  | "oauth.client_imported"
  | "oauth.client_deleted"
  | "oauth.registration_refused"
  | "oauth.consent_approved"
  | "oauth.consent_denied"
  | "oauth.grant_created"
  | "oauth.grant_imported"
  | "oauth.grant_ended"
  | "oauth.token_failed"
  | "oauth.token_refreshed"
  | "jwt.issued"
  | "device_session.created"
  | "device_session.refreshed"
  | "device_session.proof_failed"
  | "agent.created"
  | "agent.imported"
  | "agent.token_rotated"
  | "agent.revoked"
  | "agent.used"
  | "invitation.created"
  | "invitation.sent"
  | "invitation.send_refused"
  | "invitation.accepted"
  | "invitation.accept_failed"
  | "invitation.ended"
  | "recovery_codes.generated"
  | "recovery_codes.revoked"
  | "recovery_code.redeemed"
  | "recovery_code.redeem_failed"
  | "recovery_code.locked";

export interface AuditEvent {
  type: AuditEventType;
  at: Date;
  accountId?: string;
  sessionId?: string;
  flowId?: string;
  credentialId?: string;
  /** Id of a TOTP factor. */
  factorId?: string;
  verificationId?: string;
  challengeId?: string;
  addressDigest?: string;
  /**
   * E-mail sign-in events: keyed hash of the caller's `clientKey`, never the key. `none` for a
   * flow of a release before 0.6.0.
   */
  clientDigest?: string;
  purpose?: string;
  method?: string;
  reason?: string;
  /** SHA-256 hex of the approved payload, for approval events. */
  payloadHash?: string;
  /** Approval proof level, for approval events: `signature` or `code-confirmation`. */
  level?: string;
  /** OIDC events: the configured provider id, or the provider kind for imports and removals. */
  provider?: string;
  /** OIDC events: id of the link between an account and a provider subject. */
  linkId?: string;
  /** API token events: the token's id, never the token or its digest. */
  tokenId?: string;
  /**
   * `api_token.created` and `api_token.imported`: the scopes the token was given. OAuth consent
   * and grant events: the scopes of the consent or grant.
   */
  scopes?: string[];
  /** OAuth events: the public `client_id`. */
  clientId?: string;
  /** OAuth events: the id of the grant, never a token. */
  grantId?: string;
  /** `jwt.issued`: the `aud` claim of the token. */
  audience?: string;
  /** `jwt.issued`: the `kid` of the signing key. */
  keyId?: string;
  /** `jwt.issued`: the `jti` claim, never the token, its signature or its custom claims. */
  jwtId?: string;
  /**
   * Agent events: the agent's id. `jwt.issued`: the agent id of the `act` claim, if the token
   * has one.
   */
  agentId?: string;
  /**
   * Device session events, and `session.expired` of a device session: the consumer's device id.
   * Never the device name, the platform, a token, a challenge, a signature or a key.
   */
  deviceId?: string;
  /** Invitation events: the invitation's id, never its token or its digest. */
  invitationId?: string;
  /** Recovery code events: the id of the code set. */
  setId?: string;
  /** `recovery_code.redeemed`: the id of the redeemed code, never the code or its digest. */
  recoveryCodeId?: string;
  /** `recovery_codes.generated` and `recovery_codes.revoked`: how many codes. */
  count?: number;
  /** `recovery_code.redeemed`: the unused codes left in the set. */
  remaining?: number;
}

/**
 * Receives audit events. identkit awaits `emit`; if it throws, the calling operation
 * fails, so an operation never succeeds without its audit record. Two exceptions:
 * `api_token.used` is best effort, and `apiTokens.verify` still succeeds (see the option
 * `apiTokens.onAuditError`); `oauth.token_refreshed` is best effort, and the refresh still
 * succeeds (see the option `oauth.onAuditError`); `agent.used` is best effort, and
 * `agents.validate` still succeeds (see the option `agents.onAuditError`). `jwt.issued` is
 * strict unless the option `jwt.auditIssued` is `best_effort` (see `jwt.onAuditError`).
 */
export interface AuditSink {
  emit(event: AuditEvent): void | Promise<void>;
}
