/**
 * Runs every step in order, also after a step failed. One failure is thrown as it is. Several
 * failures are thrown as one `AggregateError`, whose `errors` keep the order of the steps, so
 * `errors[0]` is the first failure. For cleanup that must run when an audit sink throws,
 * without hiding any error.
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
  if (failures.length === 1) throw failures[0];
  if (failures.length > 1) throw new AggregateError(failures, "more than one step failed");
}
