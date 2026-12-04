"use client";

import { useLocale, useTranslations } from "next-intl";
import { Link, usePathname } from "@/i18n/navigation";

const PAGES = [
  ["/", "home"],
  ["/sign-in", "signIn"],
  ["/link", "link"],
  ["/second-factor", "secondFactor"],
  ["/passkeys", "passkeys"],
  ["/step-up", "stepUp"],
] as const;

export function SiteNav() {
  const t = useTranslations("nav");
  const pathname = usePathname();
  const other = useLocale() === "de" ? "en" : "de";
  return (
    <nav aria-label={t("label")} className="flex flex-wrap items-center gap-x-4 gap-y-2 text-sm">
      {PAGES.map(([href, key]) => (
        <Link
          key={href}
          href={href}
          aria-current={pathname === href ? "page" : undefined}
          className="text-muted-foreground underline-offset-4 hover:underline aria-[current=page]:font-medium aria-[current=page]:text-foreground"
        >
          {t(key)}
        </Link>
      ))}
      <Link href={pathname} locale={other} className="ml-auto underline underline-offset-4">
        {t("language")}
      </Link>
    </nav>
  );
}
