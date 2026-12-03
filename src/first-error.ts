/**
 * Runs every step in order, also after a step failed, and then throws the first error. For
 * cleanup that must run when an audit sink throws, without hiding the sink's error.
 */
export async function runAll(...steps: Array<() => Promise<unknown>>): Promise<void> {
  let failure: { error: unknown } | null = null;
  for (const step of steps) {
    try {
      await step();
    } catch (error) {
      failure ??= { error };
    }
  }
  if (failure) throw failure.error;
}
