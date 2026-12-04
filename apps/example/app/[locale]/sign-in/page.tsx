import { setRequestLocale } from "next-intl/server";
import { PageTitle } from "@/components/page-title";
import { SignInDemo } from "@/components/demo/sign-in-demo";

export default async function Page({ params }: { params: Promise<{ locale: string }> }) {
  setRequestLocale((await params).locale);
  return (
    <>
      <PageTitle page="signIn" />
      <SignInDemo />
    </>
  );
}
