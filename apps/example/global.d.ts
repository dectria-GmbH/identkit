import type { routing } from "./i18n/routing";
import type messages from "./messages/de.json";

// Types the app's own texts: a key missing in de.json fails the typecheck. The guard test
// keeps en.json at the same keys.
declare module "next-intl" {
  interface AppConfig {
    Locale: (typeof routing.locales)[number];
    Messages: typeof messages;
  }
}
