/** Errors of the recovery code cleanup, which must not hide another error. */
const cleanupErrors = new WeakSet<object>();

/**
 * Marks an error as one of the recovery code cleanup and returns it. A value that is no object
 * cannot carry a mark: an `Error` wraps it and keeps it as `cause`.
 */
export function markCleanupError(error: unknown): object {
  const marked =
    typeof error === "object" && error !== null
      ? error
      : new Error(String(error), { cause: error });
  cleanupErrors.add(marked);
  return marked;
}

/**
 * Turns the errors of several steps into one error to throw. The first error goes up as it is,
 * as before the recovery codes. Only if one of the errors comes from the recovery code cleanup
 * (see `markCleanupError`), an `AggregateError` holds all errors in step order, so `errors[0]`
 * is the first failure. The `AggregateError` counts as a cleanup error itself, so that it
 * survives a further combination.
 */
export function combineErrors(errors: unknown[]): unknown {
  const [first] = errors;
  const involved = errors.some(
    (error) => typeof error === "object" && error !== null && cleanupErrors.has(error),
  );
  if (errors.length === 1 || !involved) return first;
  return markCleanupError(new AggregateError(errors, "more than one step failed"));
}

/**
 * Runs every step in order, also after a step failed, and then throws the errors as
 * `combineErrors` combines them. For cleanup that must run when an audit sink throws, without
 * hiding the cleanup's error.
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
