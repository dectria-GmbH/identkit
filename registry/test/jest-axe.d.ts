// jest-axe ships no types. The tests read only the ids and help texts of the violations.
declare module "jest-axe" {
  interface Violation {
    id: string;
    help: string;
    nodes: { target: unknown[] }[];
  }
  export function axe(html: Element | string): Promise<{ violations: Violation[] }>;
}
