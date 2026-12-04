import { getTranslations, setRequestLocale } from "next-intl/server";
import { pageLocale } from "@/i18n/routing";
import { SessionPanel } from "@/components/demo/session-panel";
import { Link } from "@/i18n/navigation";

const SCREENS = [
  ["/sign-in", "signIn"],
  ["/link", "link"],
  ["/second-factor", "secondFactor"],
  ["/passkeys", "passkeys"],
  ["/step-up", "stepUp"],
] as const;

export default async function Home({ params }: { params: Promise<{ locale: string }> }) {
  const { locale } = await params;
  setRequestLocale(pageLocale(locale));
  const t = await getTranslations("home");
  const nav = await getTranslations("nav");
  return (
    <>
      <div className="grid gap-2">
        <h1 className="text-2xl font-semibold">{t("title")}</h1>
        <p className="text-muted-foreground">{t("intro")}</p>
      </div>
      <SessionPanel />
      <ul className="grid gap-3">
        {SCREENS.map(([href, key]) => (
          <li key={href} className="grid gap-1">
            <Link href={href} className="font-medium underline underline-offset-4">
              {nav(key)}
            </Link>
            <span className="text-sm text-muted-foreground">{t(key)}</span>
          </li>
        ))}
      </ul>
    </>
  );
}
