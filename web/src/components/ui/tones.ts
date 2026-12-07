/** Semantic tones shared by badges, dots, and stats. */
export type Tone = "neutral" | "accent" | "info" | "success" | "warning" | "alert" | "danger" | "violet";

export const TONE_TEXT: Record<Tone, string> = {
  neutral: "text-fg-secondary",
  accent: "text-accent-cyan",
  info: "text-accent-blue",
  success: "text-accent-green",
  warning: "text-accent-yellow",
  alert: "text-accent-orange",
  danger: "text-accent-red",
  violet: "text-accent-purple",
};

/** Risk levels, lowest to highest. */
export const RISK_LEVELS = ["GREEN", "BLUE", "YELLOW", "ORANGE", "RED"] as const;
export type RiskLevel = (typeof RISK_LEVELS)[number];
