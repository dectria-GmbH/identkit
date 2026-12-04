import { setRequestLocale } from "next-intl/server";
import { PageTitle } from "@/components/page-title";
import { PasskeysDemo } from "@/components/demo/passkeys-demo";

export default async function Page({ params }: { params: Promise<{ locale: string }> }) {
  setRequestLocale((await params).locale);
  return (
    <>
      <PageTitle page="passkeys" />
      <PasskeysDemo />
    </>
  );
}
