import { createElement, type ReactNode } from "react";
import { AuthClientProvider, createAuthClient } from "@identkit/react";
import { GET, POST } from "@/app/api/auth/[...identkit]/route";

const ORIGIN = "http://localhost:3000";

/**
 * The network layer of one browser tab, in process: it adds `Origin` and `Sec-Fetch-Site` as a
 * browser does, keeps the cookies of the handler, and calls the route handler of the app.
 */
export function createTab() {
  const jar = new Map<string, string>();
  const fetch = async (input: RequestInfo | URL, init: RequestInit = {}): Promise<Response> => {
    const href = input instanceof Request ? input.url : input instanceof URL ? input.href : input;
    const url = new URL(href, ORIGIN);
    const method = (init.method ?? "GET").toUpperCase();
    const headers = new Headers(init.headers);
    if (method !== "GET") headers.set("origin", ORIGIN);
    headers.set("sec-fetch-site", "same-origin");
    if (jar.size > 0) headers.set("cookie", [...jar].map(([k, v]) => `${k}=${v}`).join("; "));
    const request = new Request(url, {
      method,
      headers,
      ...(init.body === undefined || init.body === null ? {} : { body: init.body }),
    });
    const response = await (method === "GET" ? GET(request) : POST(request));
    for (const cookie of response.headers.getSetCookie()) {
      const [pair = ""] = cookie.split(";");
      const name = pair.slice(0, pair.indexOf("="));
      if (/Max-Age=0(;|$)/.test(cookie)) jar.delete(name);
      else jar.set(name, pair.slice(pair.indexOf("=") + 1));
    }
    return response;
  };
  const client = createAuthClient({ fetch });
  const wrapper = ({ children }: { children: ReactNode }) =>
    createElement(AuthClientProvider, { client }, children);
  return { client, wrapper };
}
