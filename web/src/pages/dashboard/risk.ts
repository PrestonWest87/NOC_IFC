import type { RiskLevel } from "../../components/ui/tones";

/** CIS / MS-ISAC alert level names and score ranges (Severity = Criticality + Lethality − System − Network countermeasures). */
export const RISK_INFO: Record<RiskLevel, { name: string; range: string; description: string }> = {
  GREEN: { name: "Low", range: "−8 to −5", description: "Normal probing and low-risk viruses. Continue routine monitoring and patching." },
  BLUE: { name: "Guarded", range: "−4 to −2", description: "General risk of increased hacking or malicious activity; no known severe exploits or significant impacts yet." },
  YELLOW: { name: "Elevated", range: "−1 to +2", description: "Known vulnerabilities being exploited with moderate damage, or high potential for disruption." },
  ORANGE: { name: "High", range: "+3 to +5", description: "Core infrastructure targeted: multiple service outages, critical vulnerabilities actively exploited with significant impact." },
  RED: { name: "Severe", range: "+6 to +8", description: "Widespread outages and destructive compromises of SCADA or critical systems; potential loss of life or economic security." },
};

export const RISK_TEXT: Record<RiskLevel, string> = {
  GREEN: "text-risk-green", BLUE: "text-risk-blue", YELLOW: "text-risk-yellow", ORANGE: "text-risk-orange", RED: "text-risk-red",
};
export const RISK_BAR: Record<RiskLevel, string> = {
  GREEN: "bg-risk-green", BLUE: "bg-risk-blue", YELLOW: "bg-risk-yellow", ORANGE: "bg-risk-orange", RED: "bg-risk-red",
};
/** Bar fill for a level, so domain bars read low → severe left to right. */
export const RISK_FILL: Record<RiskLevel, number> = { GREEN: 20, BLUE: 40, YELLOW: 60, ORANGE: 80, RED: 100 };

export function asRiskLevel(value: unknown): RiskLevel | null {
  const level = String(value ?? "").toUpperCase();
  return level in RISK_INFO ? (level as RiskLevel) : null;
}
