import { setRequestLocale } from "next-intl/server";
import { PageTitle } from "@/components/page-title";
import { StepUpDemo } from "@/components/demo/step-up-demo";

export default async function Page({ params }: { params: Promise<{ locale: string }> }) {
  setRequestLocale((await params).locale);
  return (
    <>
      <PageTitle page="stepUp" />
      <StepUpDemo />
    </>
  );
}
