/**
 * A failed store step of the recovery code cleanup. Call-scoped by construction: the flag lives
 * in this wrapper. `combineErrors` re-wraps its result, and `recoveryCodes.revoke`, `removed` and
 * `finishThenRunHook` unwrap it before an error leaves the call. So the error object that it
 * holds is never marked for another call.
 */
export class CleanupStepError extends Error {
  /** The error of the step. A value that is no object becomes an `Error` with it as `cause`. */
  readonly original: unknown;

  constructor(original: unknown) {
    super("recovery code cleanup step failed");
    this.name = "CleanupStepError";
    this.original =
      typeof original === "object" && original !== null
        ? original
        : new Error(String(original), { cause: original });
  }
}

/** Runs a store step of the cleanup: its failure is flagged as a cleanup failure. */
export async function cleanupStep<T>(step: () => Promise<T>): Promise<T> {
  try {
    return await step();
  } catch (error) {
    throw new CleanupStepError(error);
  }
}

/** The error without the flag. */
export function unwrapCleanup(error: unknown): unknown {
  return error instanceof CleanupStepError ? error.original : error;
}

/**
 * Turns the errors of several steps into one error to throw. The first error goes up as it is,
 * as before the recovery codes. Only if a store step of the recovery code cleanup failed and
 * another step failed too, an `AggregateError` holds all errors in step order, so `errors[0]` is
 * the first failure. The result carries the cleanup flag again (a `CleanupStepError`) if any
 * error had it, so that a later combination can still see it; `unwrapCleanup` removes it.
 */
export function combineErrors(errors: unknown[]): unknown {
  const involved = errors.some((error) => error instanceof CleanupStepError);
  const plain = errors.map(unwrapCleanup);
  const result =
    errors.length === 1 || !involved
      ? plain[0]
      : new AggregateError(plain, "more than one step failed");
  return involved ? new CleanupStepError(result) : result;
}

/**
 * Runs every step in order, also after a step failed, and then throws the errors as
 * `combineErrors` combines them. For cleanup that must run when an audit sink throws, without
 * hiding the cleanup's error. If a cleanup step failed, the error carries the flag: pass it to
 * `finishThenRunHook` or to `unwrapCleanup`.
 */
export async function runAll(...steps: Array<() => Promise<unknown>>): Promise<void> {
  const failures: unknown[] = [];
  for (const step of steps) {
    try {
      await step();
    } catch (error) {
      failures.push(error);
    }
  }
  if (failures.length > 0) throw combineErrors(failures);
}
