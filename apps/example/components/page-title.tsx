import { getTranslations } from "next-intl/server";

type Page = "signIn" | "link" | "secondFactor" | "passkeys" | "stepUp";

/**
 * The level-one heading of a screen page. The screen's card title is the visible heading, so
 * this one is for screen readers only.
 */
export async function PageTitle({ page }: { page: Page }) {
  const t = await getTranslations("nav");
  return <h1 className="sr-only">{t(page)}</h1>;
}
