import { useLocale } from "next-intl";
import type { IdentkitMessages } from "@/lib/identkit/messages";
import { de } from "@/lib/identkit/messages/de";
import { en } from "@/lib/identkit/messages/en";

const BY_LOCALE: Record<string, IdentkitMessages> = { de, en };

/** The texts of the identkit screens in the locale of the page. */
export function useIdentkitMessages(): IdentkitMessages {
  return BY_LOCALE[useLocale()] ?? de;
}
