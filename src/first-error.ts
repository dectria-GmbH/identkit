/** Errors that an audit sink threw, as far as they can carry a mark (objects). */
const sinkErrors = new WeakSet<object>();

/** Marks an error as one that the audit sink threw. */
export function markSinkError(error: unknown): void {
  if (typeof error === "object" && error !== null) sinkErrors.add(error);
}

/**
 * Turns the errors of several steps into one error to throw. One error goes up as it is. If all
 * are sink errors, the first goes up, as the audit sink contract says. If a step failed for
 * another reason (a cleanup hook, a store), an `AggregateError` holds all errors in step order,
 * so `errors[0]` is the first failure.
 */
export function combineErrors(errors: unknown[]): unknown {
  const [first] = errors;
  const onlySink = errors.every(
    (error) => typeof error === "object" && error !== null && sinkErrors.has(error),
  );
  if (errors.length === 1 || onlySink) return first;
  return new AggregateError(errors, "more than one step failed");
}

/**
 * Runs every step in order, also after a step failed, and then throws the errors as
 * `combineErrors` combines them. For cleanup that must run when an audit sink throws, without
 * hiding any error.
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
