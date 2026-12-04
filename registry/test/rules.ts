import { readdirSync, statSync } from "node:fs";
import { join } from "node:path";

// Source rules for the registry items and for apps that show them. Each could become a lint
// rule; until then the guard tests of both packages apply them.

/** Dark-mode styling: Tailwind variants, theme selectors, media queries and theme libraries. */
export const DARK_STYLE =
  /(?<![\w-])dark:|prefers-color-scheme|theme=dark|\[\.dark|(?<![\w-])\.dark\b|@custom-variant\s+dark|next-themes/;

export const EM_DASH = String.fromCharCode(0x2014);

/** Wording that tells whether an account exists for an address. */
export const ENUMERATION = [
  /no account/i,
  /no such (?:account|user)/i,
  /unknown (?:account|e-?mail|address|user)/i,
  /account (?:does not|doesn't) exist/i,
  /(?:not|n't) registered/i,
  /not found/i,
  /kein(?:e|en)? (?:konto|account|benutzer)/i,
  /nicht registriert/i,
  /nicht gefunden/i,
  /unbekannte[sr]? (?:konto|e-?mail|adresse|benutzer)/i,
  /existiert nicht/i,
  /gibt es nicht/i,
];

/** Every file below `dir`, skipping build output and dependencies. */
export function files(dir: string): string[] {
  return readdirSync(dir).flatMap((name) => {
    if (["node_modules", ".next", "dist", "test-results", "playwright-report"].includes(name)) {
      return [];
    }
    const path = join(dir, name);
    return statSync(path).isDirectory() ? files(path) : [path];
  });
}

/** All strings of a nested message object. */
export function texts(messages: unknown): string[] {
  if (typeof messages === "string") return [messages];
  if (typeof messages !== "object" || messages === null) return [];
  return Object.values(messages).flatMap(texts);
}
