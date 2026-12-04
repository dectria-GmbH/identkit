import { setRequestLocale } from "next-intl/server";
import { SecondFactorDemo } from "@/components/demo/second-factor-demo";
import { Suspense } from "react";
export default async function Page({ params }: { params: Promise<{ locale: string }> }) {
  setRequestLocale((await params).locale);
  return (
    <Suspense>
      <SecondFactorDemo />
    </Suspense>
  );
}
