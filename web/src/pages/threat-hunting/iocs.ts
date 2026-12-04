import type { LucideIcon } from "lucide-react";
import { Bug, FileCode, Globe, Hash, Link2, Mail, Network, Shield, Target } from "lucide-react";
import type { Tone } from "../../components/ui/tones";

/** IOC row from `/hunting/iocs` (keys as the API names them; CVEs are grouped with their source articles). */
export type Ioc = {
  Type: string;
  Indicator: string | null;
  Context: string;
  /** Central wall-clock time, `yyyy-MM-dd HH:mm:ss`, or "Unknown". */
  Detected: string;
  "Source Article": string;
  sources?: { link?: string; title?: string }[];
  article_count?: number;
};

export const IOC_TYPES: Record<string, { tone: Tone; icon: LucideIcon; bar: string }> = {
  IPv4: { tone: "info", icon: Globe, bar: "bg-accent-blue" },
  SHA256: { tone: "violet", icon: Hash, bar: "bg-accent-purple" },
  Domain: { tone: "success", icon: Network, bar: "bg-accent-green" },
  CVE: { tone: "danger", icon: Bug, bar: "bg-accent-red" },
  "MITRE ATT&CK": { tone: "warning", icon: Target, bar: "bg-accent-yellow" },
  URL: { tone: "accent", icon: Link2, bar: "bg-accent-cyan" },
  MD5: { tone: "alert", icon: FileCode, bar: "bg-accent-orange" },
  SHA1: { tone: "violet", icon: FileCode, bar: "bg-accent-pink" },
  Email: { tone: "accent", icon: Mail, bar: "bg-accent-cyan" },
};
export const UNKNOWN_TYPE = { tone: "neutral" as Tone, icon: Shield, bar: "bg-fg-muted" };

/** External lookup for an indicator, when one exists for its type. */
export function pivotLink(type: string, value: string): string | null {
  const encoded = encodeURIComponent(value);
  switch (type) {
    case "SHA256": case "MD5": case "SHA1": return `https://www.virustotal.com/gui/file/${encoded}`;
    case "IPv4": return `https://www.shodan.io/host/${encoded}`;
    case "Domain": return `https://www.virustotal.com/gui/domain/${encoded}`;
    case "CVE": return `https://nvd.nist.gov/vuln/detail/${encoded}`;
    case "MITRE ATT&CK": return `https://attack.mitre.org/techniques/${value.replace(/\./g, "/")}`;
    default: return null;
  }
}

/** http(s) URLs only; anything else from article data is not linked. */
export function safeUrl(value: unknown): string | null {
  if (typeof value !== "string" || value.length > 2048) return null;
  try {
    const url = new URL(value);
    return url.protocol === "https:" || url.protocol === "http:" ? url.href : null;
  } catch {
    return null;
  }
}

/** "2026-12-04 14:05:09" (already Central) → "Dec 4, 2:05 PM". Converting again would shift it by the UTC offset. */
export function formatDetected(value: string) {
  const match = /^(\d{4})-(\d{2})-(\d{2}) (\d{2}):(\d{2})/.exec(value);
  if (!match) return value || "—";
  const [, year, month, day, hour, minute] = match.map(Number);
  return new Date(year, month - 1, day, hour, minute).toLocaleString("en-US", { month: "short", day: "numeric", hour: "numeric", minute: "2-digit" });
}

/** Neutralize spreadsheet formulas in exported cells (indicator text comes from external articles). */
export function csvSafe(value: string) {
  return /^[=+\-@\t\r]/.test(value) ? `'${value}` : value;
}
