namespace NocIfc.Application.Intelligence.Preprocessing;

internal static class IntelSentenceCompressor
{
    public static void Compress(
        IntelWorkingItem item,
        string query,
        int maximumTokens,
        IntelTokenEstimator tokenEstimator)
    {
        var title = IntelTextAlgorithms.NormalizeWhitespace(item.Title);
        var compressedTitle = TruncateToBudget(
            title,
            maximumTokens,
            text => tokenEstimator.Count(text));
        var sourceText = IntelTextAlgorithms.CombineSummaryAndContent(
            item.Summary,
            item.Representative.Content);
        var completePrompt = BuildPromptText(compressedTitle, sourceText);
        if (maximumTokens > 0 && tokenEstimator.Count(completePrompt) <= maximumTokens)
        {
            item.CompressedTitle = compressedTitle;
            item.CompressedContent = sourceText;
            item.PromptText = completePrompt;
            item.EstimatedTokens = tokenEstimator.Count(completePrompt);
            return;
        }

        var sentences = IntelTextAlgorithms.SplitSentences(sourceText);

        if (sentences.Count == 0 || maximumTokens == 0)
        {
            item.CompressedTitle = maximumTokens == 0 ? string.Empty : compressedTitle;
            item.CompressedContent = string.Empty;
            item.PromptText = BuildPromptText(item.CompressedTitle, item.CompressedContent);
            item.EstimatedTokens = tokenEstimator.Count(item.PromptText);
            return;
        }

        var queryTerms = IntelTextAlgorithms.Tokenize(query)
            .Distinct(StringComparer.Ordinal)
            .OrderBy(value => value, StringComparer.Ordinal)
            .ToArray();
        var titleTerms = new HashSet<string>(
            IntelTextAlgorithms.Tokenize(title),
            StringComparer.Ordinal);
        var entityTerms = new HashSet<string>(
            IntelTextAlgorithms.Tokenize(string.Join(
                ' ',
                item.CveIds.Concat(item.EntityTags))),
            StringComparer.Ordinal);

        var rankedSentences = sentences
            .Select((sentence, index) => new RankedSentence(
                sentence,
                index,
                ScoreSentence(sentence, queryTerms, titleTerms, entityTerms)))
            .OrderByDescending(sentence => sentence.Score)
            .ThenBy(sentence => sentence.Index)
            .ToArray();

        var selected = new SortedDictionary<int, string>();
        foreach (var candidate in rankedSentences.Where(sentence => sentence.Score > 0))
        {
            var proposed = new SortedDictionary<int, string>(selected)
            {
                [candidate.Index] = candidate.Text
            };
            var proposedContent = string.Join('\n', proposed.Values);
            var proposedPrompt = BuildPromptText(compressedTitle, proposedContent);
            if (tokenEstimator.Count(proposedPrompt) <= maximumTokens)
            {
                selected[candidate.Index] = candidate.Text;
            }
        }

        item.CompressedTitle = compressedTitle;
        item.CompressedContent = string.Join('\n', selected.Values);
        item.PromptText = BuildPromptText(item.CompressedTitle, item.CompressedContent);
        item.EstimatedTokens = tokenEstimator.Count(item.PromptText);
    }

    public static string BuildPromptText(string title, string content)
    {
        if (title.Length == 0)
        {
            return content;
        }

        return content.Length == 0 ? title : $"{title}\n{content}";
    }

    private static double ScoreSentence(
        string sentence,
        IReadOnlyList<string> queryTerms,
        IReadOnlySet<string> titleTerms,
        IReadOnlySet<string> entityTerms)
    {
        var tokens = IntelTextAlgorithms.Tokenize(sentence);
        if (tokens.Count == 0)
        {
            return 0d;
        }

        var tokenSet = new HashSet<string>(tokens, StringComparer.Ordinal);
        var queryMatches = queryTerms.Count(term => tokenSet.Contains(term));
        var entityMatches = entityTerms.Count(term => tokenSet.Contains(term));
        var titleMatches = titleTerms.Count(term => tokenSet.Contains(term));

        var queryScore = queryTerms.Count == 0
            ? 0d
            : queryMatches / (double)queryTerms.Count;
        var entityScore = entityTerms.Count == 0
            ? 0d
            : entityMatches / (double)entityTerms.Count;
        var titleScore = titleTerms.Count == 0
            ? 0d
            : titleMatches / (double)titleTerms.Count;

        return queryScore * 4d
            + entityScore * 2.5d
            + titleScore * 0.75d;
    }

    private static string TruncateToBudget(
        string text,
        int maximumTokens,
        Func<string, int> countTokens)
    {
        if (text.Length == 0 || maximumTokens <= 0 || countTokens(text) <= maximumTokens)
        {
            return maximumTokens <= 0 ? string.Empty : text;
        }

        var tokens = IntelTextAlgorithms.Tokenize(text, includeStopWords: true);
        if (tokens.Count == 0)
        {
            return string.Empty;
        }

        var matches = System.Text.RegularExpressions.Regex
            .Matches(text, @"[\p{L}\p{N}]+(?:[._:/-][\p{L}\p{N}]+)*")
            .Cast<System.Text.RegularExpressions.Match>()
            .ToArray();
        var low = 0;
        var high = matches.Length;
        while (low < high)
        {
            var middle = low + ((high - low + 1) / 2);
            var end = matches[middle - 1].Index + matches[middle - 1].Length;
            var candidate = text[..end].TrimEnd();
            if (countTokens(candidate) <= maximumTokens)
            {
                low = middle;
            }
            else
            {
                high = middle - 1;
            }
        }

        if (low == 0)
        {
            return string.Empty;
        }

        var finalEnd = matches[low - 1].Index + matches[low - 1].Length;
        return text[..finalEnd].TrimEnd();
    }

    private sealed record RankedSentence(string Text, int Index, double Score);
}
