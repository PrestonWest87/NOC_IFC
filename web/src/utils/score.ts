import type { Tone } from "../components/ui/tones";

/** Article threat score tone: 80+ danger, 60+ alert, 40+ warning, otherwise neutral. */
export function scoreTone(score: number): Tone {
  return score >= 80 ? "danger" : score >= 60 ? "alert" : score >= 40 ? "warning" : "neutral";
}
