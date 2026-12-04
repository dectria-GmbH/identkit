import type { ReactNode } from "react";
import { cn } from "cn";
import { format, formatCountdown, type IdentkitMessages } from "@/lib/identkit/messages";
import type { Notice } from "@/lib/identkit/notice";

/**
 * A polite live region for progress and results. It stays in the page while empty, so a screen
 * reader announces the first text that appears in it.
 */
export function StatusText({ children, className }: { children?: ReactNode; className?: string }) {
  return (
    // Not <output>: screen readers do not all treat it as a live region.
    // oxlint-disable-next-line jsx-a11y/prefer-tag-over-role
    <p role="status" className={cn("text-sm text-muted-foreground empty:sr-only", className)}>
      {children}
    </p>
  );
}

/**
 * Text with a `{time}` placeholder, where the countdown is a `role="timer"` element. A timer is
 * not a live region, so a screen reader does not read every second. Pass `id` so that a waiting
 * button can name the text in `aria-describedby`.
 */
export function Countdown({
  template,
  seconds,
  id,
}: {
  template: string;
  seconds: number;
  id?: string | undefined;
}) {
  const [before = "", after = ""] = template.split("{time}");
  return (
    <p id={id} className="text-sm text-muted-foreground">
      {before}
      <span role="timer" className="tabular-nums">
        {formatCountdown(seconds)}
      </span>
      {after}
    </p>
  );
}

interface ErrorNoticeProps {
  notice: Notice;
  /** Seconds left of the limit in `notice`, from the hook's `retryAfter`. */
  retryAfter: number;
  common: IdentkitMessages["common"];
  /** The id of the countdown text, for a button that waits on the limit. */
  timerId?: string | undefined;
}

/**
 * An assertive live region for errors. A rate limit shows one generic text and a countdown,
 * never which limit fired. Until the first tick, the alert also holds the starting wait, so a
 * screen reader announces it once: the ticking timer stays silent. The text then goes, and a
 * field that names the region in `aria-describedby` reads only the timer. Removing text from
 * the alert is not announced. Once the countdown ends, the notice goes away.
 */
export function ErrorNotice({ notice, retryAfter, common, timerId }: ErrorNoticeProps) {
  // The wait the handler named when the limit fired: it does not tick.
  const start = notice?.kind === "limit" ? notice.seconds : null;
  const waiting = start !== null && retryAfter > 0;
  const firstSecond = start !== null && retryAfter >= Math.ceil(start);
  const text =
    notice === null
      ? null
      : notice.kind === "text"
        ? notice.text
        : notice.seconds === null
          ? common.rateLimitedLater
          : waiting
            ? common.rateLimited
            : null;
  return (
    <div className="grid gap-1">
      <p role="alert" className="text-sm text-destructive empty:sr-only">
        {text}
        {waiting && firstSecond ? (
          <span className="sr-only">
            {" "}
            {format(common.retryIn, { time: formatCountdown(start) })}
          </span>
        ) : null}
      </p>
      {waiting ? <Countdown id={timerId} template={common.retryIn} seconds={retryAfter} /> : null}
    </div>
  );
}
