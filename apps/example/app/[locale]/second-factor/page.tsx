import { Suspense } from "react";
import { setRequestLocale } from "next-intl/server";
import { SecondFactorDemo } from "@/components/demo/second-factor-demo";
import { PageTitle } from "@/components/page-title";

export default async function Page({ params }: { params: Promise<{ locale: string }> }) {
  setRequestLocale((await params).locale);
  return (
    <>
      <PageTitle page="secondFactor" />
      <Suspense>
        <SecondFactorDemo />
      </Suspense>
    </>
  );
}
