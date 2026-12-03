/**
 * Reported to `onError` when identkit cannot revoke a session. The session stays valid on the
 * server until its idle or absolute timeout. `cause` holds the error of identkit.
 */
export class SessionRevokeFailed extends Error {
  override readonly name = "SessionRevokeFailed";

  constructor(
    readonly reason: "sign_in" | "sign_out",
    cause: unknown,
  ) {
    super(
      reason === "sign_in"
        ? "the previous session could not be revoked at sign-in"
        : "a session could not be revoked at sign-out",
      { cause },
    );
  }
}
