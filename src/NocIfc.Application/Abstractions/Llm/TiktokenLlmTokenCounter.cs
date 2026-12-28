using System.Text;
using Microsoft.ML.Tokenizers;

namespace NocIfc.Application.Abstractions.Llm;

/// <summary>
/// Offline BPE token counter. Counts include an 8% safety margin; the fallback preserves the former
/// conservative character heuristic with its 25% margin if the embedded tokenizer data cannot load.
/// </summary>
public sealed class TiktokenLlmTokenCounter : ILlmTokenCounter
{
    private const int MessageFramingTokens = 4;
    private const int ReplyPrimingTokens = 3;
    private const double ExactSafetyMargin = 1.08;
    private const double LegacySafetyMargin = 1.25;
    private static readonly Lazy<TiktokenTokenizer> O200kTokenizer = new(
        () => TiktokenTokenizer.CreateForEncoding("o200k_base"),
        LazyThreadSafetyMode.ExecutionAndPublication);
    private static readonly Lazy<TiktokenTokenizer> Cl100kTokenizer = new(
        () => TiktokenTokenizer.CreateForEncoding("cl100k_base"),
        LazyThreadSafetyMode.ExecutionAndPublication);

    public static TiktokenLlmTokenCounter Shared { get; } = new();

    public int CountTextTokens(string text, string? modelName = null)
    {
        ArgumentNullException.ThrowIfNull(text);
        try
        {
            return AddExactSafetyMargin(GetTokenizer(modelName).CountTokens(text));
        }
        catch (Exception)
        {
            return AddLegacySafetyMargin(EstimateLegacyTextTokens(text));
        }
    }

    public int CountChatTokens(string systemPrompt, string userPrompt, string? modelName = null)
    {
        ArgumentNullException.ThrowIfNull(systemPrompt);
        ArgumentNullException.ThrowIfNull(userPrompt);
        try
        {
            var tokenizer = GetTokenizer(modelName);
            var exactCount = (long)tokenizer.CountTokens(systemPrompt)
                + tokenizer.CountTokens(userPrompt)
                + (MessageFramingTokens * 2)
                + ReplyPrimingTokens;
            return AddExactSafetyMargin(exactCount);
        }
        catch (Exception)
        {
            var legacyCount = 16L
                + (8L * 2)
                + EstimateLegacyTextTokens(systemPrompt)
                + EstimateLegacyTextTokens(userPrompt);
            return AddLegacySafetyMargin(legacyCount);
        }
    }

    private static TiktokenTokenizer GetTokenizer(string? modelName) =>
        UsesLegacyCl100kEncoding(modelName)
            ? Cl100kTokenizer.Value
            : O200kTokenizer.Value;

    private static bool UsesLegacyCl100kEncoding(string? modelName)
    {
        var model = (modelName ?? "").Trim().ToLowerInvariant();
        return model.StartsWith("gpt-3.5", StringComparison.Ordinal)
            || string.Equals(model, "gpt-4", StringComparison.Ordinal)
            || model.StartsWith("gpt-4-", StringComparison.Ordinal);
    }

    private static int AddExactSafetyMargin(long exactCount) =>
        (int)Math.Clamp(Math.Ceiling(exactCount * ExactSafetyMargin), 0, int.MaxValue);

    private static int AddLegacySafetyMargin(long estimatedCount) =>
        (int)Math.Clamp(Math.Ceiling(estimatedCount * LegacySafetyMargin), 0, int.MaxValue);

    private static int EstimateLegacyTextTokens(string text)
    {
        long estimate = 0;
        long asciiWordCharacters = 0;

        void FlushWord()
        {
            if (asciiWordCharacters == 0) return;
            estimate += (asciiWordCharacters + 2) / 3;
            asciiWordCharacters = 0;
        }

        foreach (var rune in text.EnumerateRunes())
        {
            if (Rune.IsWhiteSpace(rune))
            {
                FlushWord();
            }
            else if (Rune.IsLetterOrDigit(rune) && rune.IsAscii)
            {
                asciiWordCharacters++;
            }
            else if (Rune.IsLetterOrDigit(rune))
            {
                FlushWord();
                estimate += 2;
            }
            else
            {
                FlushWord();
                estimate++;
            }
        }
        FlushWord();
        return (int)Math.Min(int.MaxValue, estimate);
    }
}
