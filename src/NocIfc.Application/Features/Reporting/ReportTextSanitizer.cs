using System.Text;

namespace NocIfc.Application.Features.Reporting;

/// <summary>Removes emoji code points and sequence markers from report prose while preserving ordinary text.</summary>
public static class ReportTextSanitizer
{
    public static string? StripEmojiIfPresent(string? value) =>
        value is null ? null : StripEmoji(value);

    public static string StripEmoji(string? value)
    {
        if (string.IsNullOrEmpty(value)) return "";

        var runes = new List<Rune>();
        foreach (var rune in value.EnumerateRunes()) runes.Add(rune);
        var result = new StringBuilder(value.Length);
        for (var index = 0; index < runes.Count; index++)
        {
            var current = runes[index].Value;
            if (TrySkipKeycap(runes, index, out var endIndex))
            {
                index = endIndex;
                continue;
            }

            var next = index + 1 < runes.Count ? runes[index + 1].Value : -1;
            if (IsSequenceMarker(current)
                || IsEmojiPresentation(current) && next != 0xFE0E
                || IsExtendedPictographic(current) && (next is 0xFE0F or 0x200D))
            {
                continue;
            }

            result.Append(runes[index].ToString());
        }
        return result.ToString();
    }

    private static bool TrySkipKeycap(IReadOnlyList<Rune> runes, int index, out int endIndex)
    {
        endIndex = index;
        var value = runes[index].Value;
        if (value is not (0x23 or 0x2A or >= 0x30 and <= 0x39)) return false;

        var markerIndex = index + 1;
        if (markerIndex < runes.Count && runes[markerIndex].Value == 0xFE0F) markerIndex++;
        if (markerIndex >= runes.Count || runes[markerIndex].Value != 0x20E3) return false;
        endIndex = markerIndex;
        return true;
    }

    private static bool IsSequenceMarker(int value) =>
        value is 0x200D or 0xFE0E or 0xFE0F or 0x20E3
        || value is >= 0xE0020 and <= 0xE007F
        || value is >= 0x1F1E6 and <= 0x1F1FF
        || value is >= 0x1F3FB and <= 0x1F3FF;

    private static bool IsEmojiPresentation(int value) =>
        value is >= 0x1F000 and <= 0x1FAFF
        || value is >= 0x231A and <= 0x231B
        || value is >= 0x23E9 and <= 0x23EC
        || value is 0x23F0 or 0x23F3
        || value is >= 0x25FD and <= 0x25FE
        || value is >= 0x2614 and <= 0x2615
        || value is >= 0x2648 and <= 0x2653
        || value is 0x267F or 0x2693 or 0x26A1
        || value is >= 0x26AA and <= 0x26AB
        || value is >= 0x26BD and <= 0x26BE
        || value is >= 0x26C4 and <= 0x26C5
        || value is 0x26CE or 0x26D4 or 0x26EA
        || value is >= 0x26F2 and <= 0x26F3
        || value is 0x26F5 or 0x26FA or 0x26FD or 0x2705
        || value is >= 0x270A and <= 0x270B
        || value is 0x2728 or 0x274C or 0x274E
        || value is >= 0x2753 and <= 0x2755
        || value is 0x2757
        || value is >= 0x2795 and <= 0x2797
        || value is 0x27B0 or 0x27BF
        || value is >= 0x2B1B and <= 0x2B1C
        || value is 0x2B50 or 0x2B55;

    private static bool IsExtendedPictographic(int value) =>
        value is 0x00A9 or 0x00AE or 0x203C or 0x2049 or 0x2122 or 0x2139
        || value is >= 0x2194 and <= 0x2199
        || value is >= 0x21A9 and <= 0x21AA
        || value is >= 0x231A and <= 0x231B
        || value is 0x2328 or 0x2388 or 0x23CF
        || value is >= 0x23E9 and <= 0x23F3
        || value is >= 0x23F8 and <= 0x23FA
        || value is 0x24C2
        || value is >= 0x25AA and <= 0x25AB
        || value is 0x25B6 or 0x25C0
        || value is >= 0x25FB and <= 0x25FE
        || value is >= 0x2600 and <= 0x2605
        || value is >= 0x2607 and <= 0x2612
        || value is >= 0x2614 and <= 0x2685
        || value is >= 0x2690 and <= 0x2705
        || value is >= 0x2708 and <= 0x2712
        || value is 0x2714 or 0x2716 or 0x271D or 0x2721 or 0x2728
        || value is >= 0x2733 and <= 0x2734
        || value is 0x2744 or 0x2747 or 0x274C or 0x274E
        || value is >= 0x2753 and <= 0x2755
        || value is 0x2757
        || value is >= 0x2763 and <= 0x2767
        || value is >= 0x2795 and <= 0x2797
        || value is 0x27A1 or 0x27B0 or 0x27BF
        || value is >= 0x2934 and <= 0x2935
        || value is >= 0x2B05 and <= 0x2B07
        || value is >= 0x2B1B and <= 0x2B1C
        || value is 0x2B50 or 0x2B55 or 0x3030 or 0x303D or 0x3297 or 0x3299;
}
