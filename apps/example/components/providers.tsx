"use client";

import type { ReactNode } from "react";
import { AuthClientProvider, createAuthClient } from "@identkit/react";

// A path as base URL works at module scope, also during server rendering.
const auth = createAuthClient({ baseUrl: "/api/auth" });

export function Providers({ children }: { children: ReactNode }) {
  return <AuthClientProvider client={auth}>{children}</AuthClientProvider>;
}
