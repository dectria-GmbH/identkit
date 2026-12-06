import createMiddleware from "next-intl/middleware";
import { routing } from "./i18n/routing";

export default createMiddleware(routing);

export const config = {
  // Every page, but not the auth handler, Next.js files or files with an extension.
  matcher: ["/((?!api|_next|.*\\..*).*)"],
};
