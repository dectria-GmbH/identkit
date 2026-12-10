import type { AuthHookError } from "identkit/react";
import type { IdentkitMessages } from "@/lib/identkit/messages";

/**
 * What a screen shows for the error of its hook:
 * - `limit`: a rate limit. The screen shows the generic limit text and a countdown, never which
 *   limit fired. `seconds` is the wait the handler named, or null if it named no end.
 * - `text`: one sentence.
 * - null: nothing to show, for example after an aborted request.
 */
export type Notice =
  | { kind: "limit"; seconds: number | null }
  | { kind: "text"; text: string }
  | null;

/** Texts that a screen sets for single error codes. Every other code gets a common text. */
export type ErrorTexts = Partial<Record<AuthHookError["code"], string>>;

/**
 * Maps a hook error to a notice. `texts` wins over the common texts, so a screen can say
 * "wrong code" for `invalid_code`. `fallback` replaces the common texts for every code that
 * `texts` does not name: the passkey sign-in uses it to show one text for every failure.
 */
export function noticeFor(
  error: AuthHookError | null,
  common: IdentkitMessages["common"],
  texts: ErrorTexts = {},
  fallback?: string,
): Notice {
  if (error === null || error.code === "aborted") return null;
  if (error.code === "rate_limited") return { kind: "limit", seconds: error.retryAfter };
  const own = texts[error.code];
  if (own !== undefined) return { kind: "text", text: own };
  if (fallback !== undefined) return { kind: "text", text: fallback };
  switch (error.code) {
    case "network_error":
      return { kind: "text", text: common.networkError };
    case "internal_error":
    case "unexpected_response":
      return { kind: "text", text: common.serverError };
    case "not_allowed":
      return { kind: "text", text: common.notAllowed };
    default:
      return { kind: "text", text: common.failed };
  }
}
