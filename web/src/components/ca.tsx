import { useState } from "react";
import { daysUntil, formatDate, type CAMove, type CAStatus } from "../api";
import { Badge, cx } from "./ui";

export function CAStatusBadge({ status, archived, move }: { status: CAStatus; archived?: boolean; move?: CAMove }) {
  if (move) return move.running ? <Badge tone="amber">Moving …</Badge> : <Badge tone="red">Move interrupted</Badge>;
  if (archived) return <Badge tone="gray">Archived</Badge>;
  switch (status.state) {
    case "running":
      return status.healthy ? <Badge tone="green">Running</Badge> : <Badge tone="amber">Running, not reachable</Badge>;
    case "starting":
      return <Badge tone="amber">Starting …</Badge>;
    case "stopping":
      return <Badge tone="amber">Stopping …</Badge>;
    case "crashed":
      return <Badge tone="red">Crashed – restarting soon</Badge>;
    case "failed":
      return <Badge tone="red">Failed</Badge>;
    case "unreachable":
      return <Badge tone="red">CA server unreachable</Badge>;
    default:
      return <Badge tone="gray">Stopped</Badge>;
  }
}

export function isBusy(s: CAStatus): boolean {
  return s.state === "starting" || s.state === "stopping" || s.state === "crashed";
}

export function isUp(s: CAStatus): boolean {
  return s.state === "running" || s.state === "starting";
}

/** Expiry date with a warning color below 90 and 30 days. */
export function Expiry({ value }: { value: string }) {
  const days = daysUntil(value);
  const tone = days < 30 ? "text-danger" : days < 90 ? "text-warning" : "text-fg-muted";
  const hint = days < 0 ? "expired" : days < 90 ? `${days} ${days === 1 ? "day" : "days"} left` : null;
  return (
    <span className="tabular whitespace-nowrap text-fg-muted">
      {formatDate(value)}
      {hint && <span className={cx("ml-1.5 text-xs", tone)}>{hint}</span>}
    </span>
  );
}

export function CopyButton({ text, className }: { text: string; className?: string }) {
  const [copied, setCopied] = useState(false);
  async function copy() {
    try {
      await navigator.clipboard.writeText(text);
    } catch {
      const ta = document.createElement("textarea");
      ta.value = text;
      document.body.appendChild(ta);
      ta.select();
      document.execCommand("copy");
      ta.remove();
    }
    setCopied(true);
    setTimeout(() => setCopied(false), 1500);
  }
  return (
    <button
      type="button"
      onClick={() => void copy()}
      className={cx(
        "inline-flex h-6 shrink-0 items-center gap-1 rounded-md px-1.5 text-xs font-medium text-fg-subtle transition-colors hover:bg-muted hover:text-fg",
        className,
      )}
    >
      <svg className="size-3.5" viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.4" aria-hidden="true">
        {copied ? (
          <path d="m3.5 8.5 3 3 6-7" strokeLinecap="round" strokeLinejoin="round" />
        ) : (
          <path d="M5.5 5.5V3.25c0-.4.35-.75.75-.75h6.5c.4 0 .75.35.75.75v6.5c0 .4-.35.75-.75.75H10.5M3.25 5.5h6.5c.4 0 .75.35.75.75v6.5c0 .4-.35.75-.75.75h-6.5a.75.75 0 0 1-.75-.75v-6.5c0-.4.35-.75.75-.75Z" strokeLinejoin="round" />
        )}
      </svg>
      {copied ? "Copied" : "Copy"}
    </button>
  );
}

/** Monospace value with a copy button; wraps long values. */
export function CopyValue({ value }: { value: string }) {
  return (
    <div className="flex items-start gap-2 rounded-md border border-line bg-subtle py-1 pr-1 pl-2.5">
      <code className="min-w-0 flex-1 py-0.5 font-mono text-xs leading-5 break-all text-fg">{value}</code>
      <CopyButton text={value} />
    </div>
  );
}
