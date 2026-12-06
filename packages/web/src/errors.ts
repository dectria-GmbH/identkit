/**
 * Reported to `onError` when identkit cannot revoke a session. The session may stay valid
 * until its idle or absolute timeout. `cause` holds the error of identkit.
 */
export class SessionRevokeFailed extends Error {
  override readonly name = "SessionRevokeFailed";

  constructor(
    readonly reason: "sign_in" | "sign_out" | "sign_out_pending",
    cause: unknown,
  ) {
    super(
      reason === "sign_in"
        ? "the previous session could not be revoked at sign-in"
        : reason === "sign_out"
          ? "the session could not be revoked at sign-out"
          : "the pending token could not be revoked at sign-out",
      { cause },
    );
  }
}
