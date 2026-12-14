import { readdirSync, statSync } from "node:fs";
import { join } from "node:path";

// Source rules for the registry items and for apps that show them. Each could become a lint
// rule; until then the guard tests of both packages apply them. They are the package entry of
// @identkit/registry, so an app imports them by name, not by a path into this package.

/** Dark-mode styling: Tailwind variants, theme selectors, media queries and theme libraries. */
export const DARK_STYLE =
  /(?<![\w-])dark:|prefers-color-scheme|color-scheme:\s*[^;]*\bdark|theme=["']?dark|\[\.dark|(?<![\w-])\.dark\b|className=["']dark["']|@custom-variant\s+dark|next-themes/;

export const EM_DASH = String.fromCharCode(0x2014);

/** Wording that tells whether an account exists for an address. */
export const ENUMERATION = [
  /no (?:such )?(?:account|user)/i,
  /unknown (?:account|e-?mail|address|user)/i,
  /(?:account|user|address|e-?mail) (?:does not|doesn't) exist/i,
  /(?:not|n't) registered/i,
  /(?:account|user|address|e-?mail) not found/i,
  /(?:couldn't|could not|can't|cannot) find (?:your|this|that|an?) (?:account|user|address|e-?mail)/i,
  /kein(?:e|en)? (?:konto|account|benutzer)/i,
  /nicht registriert/i,
  /(?:konto|benutzer|adresse|e-mail) (?:wurde )?nicht gefunden/i,
  /(?:konto|benutzer|adresse|e-mail)\S* (?:ist uns )?(?:nicht bekannt|unbekannt|existiert nicht)/i,
  /unbekannte[sr]? (?:konto|e-?mail|adresse|benutzer)/i,
  /(?:dieses|ein|kein) konto gibt es nicht/i,
];

/**
 * `flagged[i]` is the probe of `ENUMERATION[i]`: a rule that stops matching fails its own probe.
 * No rule may flag a text of `allowed`.
 */
export const ENUMERATION_PROBES = {
  flagged: [
    "No account for this address.",
    "Unknown e-mail address.",
    "This account does not exist.",
    "This address is not registered.",
    "Account not found.",
    "We couldn't find your account.",
    "Kein Konto für diese Adresse.",
    "Diese Adresse ist nicht registriert.",
    "Konto wurde nicht gefunden.",
    "Diese Adresse ist uns nicht bekannt.",
    "Unbekannte E-Mail-Adresse.",
    "Dieses Konto gibt es nicht.",
  ],
  allowed: ["Seite nicht gefunden.", "Diesen Link gibt es nicht mehr.", "Page not found."],
};

/** Styles that `DARK_STYLE` must flag. */
export const DARK_PROBES = [
  "dark:bg-black",
  '[data-theme="dark"] {}',
  "@media (prefers-color-scheme: dark) {}",
  ":root { color-scheme: light dark; }",
  ".dark .x {}",
  '<html className="dark">',
  "@custom-variant dark (&:is(.dark *));",
];

const ROUNDED = /(?<![\w.[-])rounded(?![\w])/;
const ONE_SIDE = /(?<![\w.[-])border-[trblse](?:-(?:0|2|4|8|\[[^\]]*\]))?(?![\w-])/;

/**
 * Class strings with rounded corners and a border on one side only. The check reads one string
 * literal at a time, so classes split over two literals of one `cn()` call pass it.
 */
export function oneSidedBorders(source: string): string[] {
  const literals = source.match(/"[^"\n]*"|'[^'\n]*'|`[^`]*`/g) ?? [];
  return literals.filter((literal) => ROUNDED.test(literal) && ONE_SIDE.test(literal));
}

/** Class strings that `oneSidedBorders` must flag, and class strings it must pass. */
export const BORDER_PROBES = {
  flagged: [
    '"rounded-b-xl border-t bg-muted/50"',
    '"rounded-lg sm:border-l-2"',
    "'border-e rounded-md'",
    "`rounded-[min(var(--radius-md),10px)] border-b-[3px]`",
  ],
  allowed: [
    '"rounded-lg border border-input"',
    '"rounded-t-xl [.border-b]:pb-4"',
    '"rounded-xl border-transparent"',
    '"border-t bg-muted/50 p-4"',
  ],
};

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
