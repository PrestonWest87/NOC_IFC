using System.Collections.Concurrent;
using System.Text.RegularExpressions;
using NocIfc.Domain.Threat;

namespace NocIfc.Application.Features.Threat;

public static class KeywordScorer
{
    private static readonly ConcurrentDictionary<string, Regex> Patterns = new(StringComparer.Ordinal);

    public static KeywordScore Score(string text, IEnumerable<KeywordWeight> keywordWeights)
    {
        ArgumentNullException.ThrowIfNull(text);
        ArgumentNullException.ThrowIfNull(keywordWeights);

        var normalizedText = text.ToLowerInvariant();
        var reasons = new List<string>();
        double score = 0;

        foreach (var keyword in keywordWeights)
        {
            var normalizedWord = keyword.Word.ToLowerInvariant();
            if (normalizedWord.Length == 0 || !Pattern(normalizedWord).IsMatch(normalizedText))
            {
                continue;
            }

            score += keyword.Weight;
            reasons.Add(normalizedWord);
        }

        return new KeywordScore(Math.Min(score, 100), reasons);
    }

    /// <summary>
    /// Whole-word match that also accepts a plain s/es/ed/ing suffix ("exploit" matches "exploited"), so short keywords
    /// such as "ai" or "rce" no longer match inside "said" or "source".
    /// </summary>
    private static Regex Pattern(string word) => Patterns.GetOrAdd(word, value => new Regex(
        $@"(?<![\p{{L}}\p{{N}}]){Regex.Escape(value)}(?:s|es|ed|ing)?(?![\p{{L}}\p{{N}}])",
        RegexOptions.CultureInvariant | RegexOptions.Compiled));
}
