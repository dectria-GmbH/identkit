import { Suspense } from "react";
import { setRequestLocale } from "next-intl/server";
import { pageLocale } from "@/i18n/routing";
import { SecondFactorDemo } from "@/components/demo/second-factor-demo";
import { PageTitle } from "@/components/page-title";

export default async function Page({ params }: { params: Promise<{ locale: string }> }) {
  setRequestLocale(pageLocale((await params).locale));
  return (
    <>
      <PageTitle page="secondFactor" />
      <Suspense>
        <SecondFactorDemo />
      </Suspense>
    </>
  );
}
