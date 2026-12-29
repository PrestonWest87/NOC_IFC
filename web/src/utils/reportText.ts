const KEYCAP_EMOJI = /[#*0-9]\uFE0F?\u20E3/gu;
const DEFAULT_EMOJI_PRESENTATION = /\p{Emoji_Presentation}(?!\uFE0E)/gu;
const TEXT_EMOJI_PRESENTATION = /\p{Extended_Pictographic}(?=\uFE0F|\u200D)/gu;
const EMOJI_SEQUENCE_MARKERS = /[\p{Regional_Indicator}\p{Emoji_Modifier}\uFE0E\uFE0F\u200D\u20E3\u{E0020}-\u{E007F}]/gu;

/** Strip emoji presentation, flags, keycaps, modifiers, and joined emoji sequences from report prose. */
export function stripReportEmojis(value: string | null | undefined): string {
  return (value ?? "")
    .replace(KEYCAP_EMOJI, "")
    .replace(TEXT_EMOJI_PRESENTATION, "")
    .replace(DEFAULT_EMOJI_PRESENTATION, "")
    .replace(EMOJI_SEQUENCE_MARKERS, "");
}
