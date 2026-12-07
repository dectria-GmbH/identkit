import { createContext, createElement, useContext, type ReactNode } from "react";
import type { AuthClient } from "./client.js";

const AuthClientContext = createContext<AuthClient | null>(null);

export interface AuthClientProviderProps {
  client: AuthClient;
  children?: ReactNode;
}

/** Gives the hooks below it their client. Create the client once, outside of render. */
export function AuthClientProvider({ client, children }: AuthClientProviderProps): ReactNode {
  return createElement(AuthClientContext, { value: client }, children);
}

/** The client of the nearest `AuthClientProvider`. Throws outside of one. */
export function useAuthClient(): AuthClient {
  const client = useContext(AuthClientContext);
  if (client === null) throw new Error("useAuthClient needs an AuthClientProvider above it");
  return client;
}
