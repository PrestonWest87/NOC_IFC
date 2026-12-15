import { chicagoDateString } from "../../utils/timezone";

export type HuntArticle = { id?: number; title?: string; link?: string; source?: string; summary?: string | null; published_date?: string | null; score?: number | null };

const escapeLiteral = (value: string) => value.replace(/\\/g, "\\\\").replace(/"/g, '\\"').replace(/[\r\n]/g, " ");

/**
 * Markdown detection-package template for a hunt target, assembled in the browser from the matching reports:
 * report excerpts, CVEs mentioned, sources, starter SPL/KQL queries, and a YARA stub. No model is involved.
 */
export function buildDetectionPackage(target: string, articles: HuntArticle[]): string {
  if (articles.length === 0) return `No intelligence reports found for "${target}".`;
  const literal = escapeLiteral(target);
  const cves = [...new Set(articles.flatMap(article => JSON.stringify(article).match(/cve-\d{4}-\d{4,7}/gi) ?? []).map(cve => cve.toUpperCase()))];
  const sources = [...new Set(articles.map(article => article.source).filter(Boolean))];
  const ruleName = `hunt_${target.replace(/[^a-zA-Z0-9]/g, "_").toLowerCase()}_iocs`;
  const reference = (articles[0].title || articles[0].source || "").slice(0, 40).replace(/[^a-zA-Z0-9 ]/g, "");

  return [
    `# Detection package: ${target.toUpperCase()}`,
    `Built from ${articles.length} intelligence report${articles.length === 1 ? "" : "s"}.`,
    "",
    "## 1. Threat overview",
    "",
    ...articles.slice(0, 8).flatMap((article, index) => {
      const summary = article.summary || "";
      return [`${index + 1}. **${article.title || `Report ${index + 1}`}** (${article.source || "Unknown source"})${summary ? `: ${summary.slice(0, 300)}${summary.length > 300 ? "…" : ""}` : ""}`];
    }),
    "",
    "## 2. Vulnerabilities and sources",
    "",
    cves.length ? `Associated CVEs: ${cves.slice(0, 15).join(", ")}` : "No specific CVEs identified in the source reports.",
    "",
    ...sources.slice(0, 8).map(source => `- ${source}`),
    "",
    "## 3. SIEM hunt queries",
    "",
    "```spl",
    `index=* "${literal}"`,
    "| stats count by src_ip, dest_ip, user",
    "| sort -count",
    "```",
    "",
    "```kql",
    `event.dataset:("winlog" OR "syslog") AND message:*${literal.replace(/\s+/g, "* AND message:*")}*`,
    "```",
    "",
    "## 4. YARA stub",
    "",
    "```yara",
    `rule ${ruleName} {`,
    "  meta:",
    `    description = "Detection rule for ${literal} indicators"`,
    `    author = "NOC Intelligence Fusion Center"`,
    `    date = "${chicagoDateString()}"`,
    "  strings:",
    ...target.split(/\s+/).filter(Boolean).map((word, index) => `    $s${index + 1} = "${escapeLiteral(word)}" nocase`),
    ...(reference ? [`    $ref = "${escapeLiteral(reference)}" ascii wide`] : []),
    "  condition:",
    "    any of them",
    "}",
    "```",
  ].join("\n");
}
