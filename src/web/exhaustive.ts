/**
 * The `default` branch of a switch that covers every case. A new case in the switched type
 * fails to compile; a value from untyped code throws.
 */
export function exhaustive(value: never): never {
  throw new Error(`unexpected value: ${JSON.stringify(value)}`);
}
