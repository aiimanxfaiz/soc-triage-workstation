import { clsx, type ClassValue } from "clsx";
import { twMerge } from "tailwind-merge";
import type { Priority, TriageStatus } from "@/types/incident";

export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs));
}

export const PRIORITY_RANK: Record<Priority, number> = {
  Low: 1,
  Medium: 2,
  High: 3,
  Critical: 4,
};

export function effectivePriority(inc: {
  effective_priority?: Priority;
  priority_level: Priority;
}): Priority {
  return inc.effective_priority ?? inc.priority_level;
}

// Priority is rendered as plain colored text, never a bordered pill. The palette
// is deliberately muted so severity reads clearly without glowing on the dark canvas.
export const PRIORITY_TEXT: Record<Priority, string> = {
  Critical: "text-red-400 font-semibold",
  High: "text-orange-300/85 font-semibold",
  Medium: "text-zinc-200 font-medium",
  Low: "text-zinc-500 font-medium",
};

export const STATUS_CLASS: Record<TriageStatus, string> = {
  New: "bg-zinc-900/80 text-zinc-200 border-zinc-700/70",
  "Under Review": "bg-orange-500/10 text-orange-300 border-orange-500/30",
  Escalated: "bg-red-500/15 text-red-300 border-red-500/30",
  Closed: "bg-emerald-500/10 text-emerald-300 border-emerald-500/30",
};

export const STATUS_DOT_COLOR: Record<TriageStatus, string> = {
  New: "bg-zinc-400",
  "Under Review": "bg-orange-400",
  Escalated: "bg-red-500",
  Closed: "bg-emerald-500",
};

export function rbaPercent(score: number): number {
  return Math.min(100, Math.max(6, Math.round((score / 65) * 100)));
}

export function rbaBarColor(score: number): string {
  if (score >= 25) return "bg-red-500/80";
  if (score >= 16) return "bg-orange-400/70";
  if (score >= 9) return "bg-zinc-400/70";
  return "bg-zinc-600/60";
}

export function formatRelative(iso: string, nowMs: number): string {
  const ts = new Date(iso).getTime();
  if (Number.isNaN(ts)) return iso;
  const diffSec = Math.max(0, Math.floor((nowMs - ts) / 1000));
  if (diffSec < 60) return "Just now";
  const diffMin = Math.floor(diffSec / 60);
  if (diffMin < 60) return `${diffMin}m ago`;
  const diffHr = Math.floor(diffMin / 60);
  if (diffHr < 24) return `${diffHr}h ago`;
  const diffDay = Math.floor(diffHr / 24);
  return `${diffDay}d ago`;
}

export function formatTime(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toISOString().replace("T", " ").slice(0, 19) + " UTC";
}

export const TACTIC_ORDER: readonly string[] = [
  "Reconnaissance",
  "Resource Development",
  "Initial Access",
  "Execution",
  "Persistence",
  "Privilege Escalation",
  "Defense Evasion",
  "Credential Access",
  "Discovery",
  "Lateral Movement",
  "Collection",
  "Command and Control",
  "Exfiltration",
  "Impact",
];

// Numeric Wazuh rule-level chips are the same 4-tier severity encoding as
// Critical/High/Medium/Low, so they share the unified palette (tinted chips).
export function levelClass(level: number): string {
  if (level >= 12) return "bg-red-500/15 text-red-400 border border-red-500/30";
  if (level >= 8) return "bg-orange-400/15 text-orange-300/85 border border-orange-400/30";
  if (level >= 5) return "bg-zinc-400/15 text-zinc-200 border border-zinc-400/30";
  return "bg-zinc-600/15 text-zinc-500 border border-zinc-600/30";
}
