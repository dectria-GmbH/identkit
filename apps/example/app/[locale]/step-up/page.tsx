import { setRequestLocale } from "next-intl/server";
import { StepUpDemo } from "@/components/demo/step-up-demo";

export default async function Page({ params }: { params: Promise<{ locale: string }> }) {
  setRequestLocale((await params).locale);
  return <StepUpDemo />;
}
