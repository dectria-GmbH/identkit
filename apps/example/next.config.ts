import type { NextConfig } from "next";
import createNextIntlPlugin from "next-intl/plugin";

const withNextIntl = createNextIntlPlugin("./i18n/request.ts");

const config: NextConfig = {
  // The typecheck task runs TypeScript 7. `next build` loads TypeScript 6 only for its own
  // setup, because TypeScript 7.0 has no compiler API yet.
  typescript: { ignoreBuildErrors: true },
  // A sign-in link carries its token in the query. No page of the app sends its address on.
  async headers() {
    return [{ source: "/:path*", headers: [{ key: "Referrer-Policy", value: "no-referrer" }] }];
  },
};

export default withNextIntl(config);
