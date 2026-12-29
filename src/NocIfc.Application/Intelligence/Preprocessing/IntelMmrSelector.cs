namespace NocIfc.Application.Intelligence.Preprocessing;

internal static class IntelMmrSelector
{
    private static readonly IntelSelectionFloor[] FloorOrder =
    [
        IntelSelectionFloor.OtIcs,
        IntelSelectionFloor.ArkansasHazard,
        IntelSelectionFloor.Kev,
        IntelSelectionFloor.Cloud
    ];

    public static IReadOnlyList<IntelWorkingItem> Select(
        IReadOnlyList<IntelWorkingItem> items,
        IntelPreprocessorOptions options,
        IntelTokenEstimator tokenEstimator)
    {
        if (items.Count == 0
            || options.MaxOutputTokens == 0
            || options.MaxSelectedItems == 0)
        {
            return Array.Empty<IntelWorkingItem>();
        }

        var orderedItems = items
            .OrderBy(item => item.Id, StringComparer.Ordinal)
            .ThenBy(item => item.Domain, StringComparer.Ordinal)
            .ToArray();
        var vectors = IntelTfidfVectorizer.Create(orderedItems
            .Select(BuildVectorText)
            .ToArray());
        var vectorIndexes = orderedItems
            .Select((item, index) => (item, index))
            .ToDictionary(pair => pair.item, pair => pair.index);
        var selected = new List<IntelWorkingItem>();
        var selectedSet = new HashSet<IntelWorkingItem>();
        var maximumSimilarities = new double[orderedItems.Length];
        var selectedTokens = 0;

        foreach (var item in orderedItems)
        {
            item.EstimatedTokens = tokenEstimator.Count(item.PromptText);
            item.QueryRelevance = QueryRelevance(item, options.Query);
        }

        foreach (var floor in FloorOrder)
        {
            var minimum = GetMinimum(options, floor);
            while (CountSelectedForFloor(floor) < minimum
                   && selected.Count < options.MaxSelectedItems)
            {
                var candidate = FindBestCandidate(
                    orderedItems.Where(item => item.SelectionFloors.Contains(floor)),
                    selectedSet,
                    selectedTokens,
                    options,
                    maximumSimilarities,
                    vectorIndexes);
                if (candidate is null)
                {
                    break;
                }

                AddSelected(candidate.Value.Item, candidate.Value.Score);
            }
        }

        while (selected.Count < options.MaxSelectedItems)
        {
            var candidate = FindBestCandidate(
                orderedItems,
                selectedSet,
                selectedTokens,
                options,
                maximumSimilarities,
                vectorIndexes);
            if (candidate is null)
            {
                break;
            }

            AddSelected(candidate.Value.Item, candidate.Value.Score);
        }

        return selected;

        int CountSelectedForFloor(IntelSelectionFloor floor) =>
            selected.Count(item => item.SelectionFloors.Contains(floor));

        void AddSelected(IntelWorkingItem item, double score)
        {
            selected.Add(item);
            selectedSet.Add(item);
            selectedTokens += item.EstimatedTokens;
            item.SelectionRank = selected.Count;
            item.SelectionScore = score;
            UpdateMaximumSimilarities(
                item,
                orderedItems,
                selectedSet,
                vectors,
                vectorIndexes,
                maximumSimilarities);
        }
    }

    public static IReadOnlyList<IntelSelectionFloor> ClassifyFloors(IntelWorkingItem item)
    {
        var allDomains = string.Join(' ', item.Domains);
        var allTags = string.Join(' ', item.Tags);
        var allMemberText = string.Join(
            '\n',
            item.Members.SelectMany(member => new[]
            {
                member.Title,
                member.Summary,
                member.Content
            }));
        var sourceText = string.Join(
            '\n',
            item.Title,
            item.Summary,
            item.OriginalContent,
            allMemberText,
            allDomains,
            allTags,
            string.Join(' ', item.EntityTags));
        var floors = new List<IntelSelectionFloor>();

        var isOtIcs = item.IsOperationalTechnology
            || IntelEntityExtractor.ContainsOtIcsSignal(allDomains)
            || IntelEntityExtractor.ContainsOtIcsSignal(allTags)
            || allDomains.Contains("operational technology", StringComparison.OrdinalIgnoreCase)
            || allDomains.Contains("industrial control", StringComparison.OrdinalIgnoreCase)
            || IntelEntityExtractor.ContainsOtIcsSignal(allMemberText)
            || item.EntityTags.Any(tag => tag.StartsWith("OT:", StringComparison.OrdinalIgnoreCase));
        if (isOtIcs)
        {
            floors.Add(IntelSelectionFloor.OtIcs);
        }

        var isArkansas = item.Members.Any(member =>
                IsArkansasLabel(member.Location)
                || IsArkansasLabel(member.Region)
                || member.Tags.Any(IsArkansasLabel))
            || IntelEntityExtractor.ContainsArkansas(allMemberText)
            || IntelEntityExtractor.ContainsArkansas(sourceText);
        var isHazard = item.IsHazard
            || allDomains.Contains("weather", StringComparison.OrdinalIgnoreCase)
            || allTags.Contains("weather", StringComparison.OrdinalIgnoreCase)
            || IntelEntityExtractor.ContainsHazardSignal(allDomains)
            || IntelEntityExtractor.ContainsHazardSignal(allTags)
            || IntelEntityExtractor.ContainsHazardSignal(allMemberText)
            || IntelEntityExtractor.ContainsHazardSignal(item.OriginalContent);
        if (isArkansas && isHazard)
        {
            floors.Add(IntelSelectionFloor.ArkansasHazard);
        }

        var isKev = item.IsKnownExploitedVulnerability
            || item.Domains.Any(domain => domain.Contains("kev", StringComparison.OrdinalIgnoreCase))
            || item.Tags.Any(tag =>
                tag.Contains("kev", StringComparison.OrdinalIgnoreCase)
                || tag.Contains("known exploited", StringComparison.OrdinalIgnoreCase))
            || IntelEntityExtractor.ContainsKnownExploitedSignal(allMemberText)
            || IntelEntityExtractor.ContainsKnownExploitedSignal(sourceText);
        if (isKev)
        {
            floors.Add(IntelSelectionFloor.Kev);
        }

        var isCloud = item.IsCloudService
            || allDomains.Contains("cloud", StringComparison.OrdinalIgnoreCase)
            || allTags.Contains("cloud", StringComparison.OrdinalIgnoreCase)
            || IntelEntityExtractor.ContainsCloudSignal(allDomains)
            || IntelEntityExtractor.ContainsCloudSignal(allTags)
            || IntelEntityExtractor.ContainsCloudSignal(allMemberText)
            || item.EntityTags.Any(tag => tag.StartsWith("CLOUD:", StringComparison.OrdinalIgnoreCase));
        if (isCloud)
        {
            floors.Add(IntelSelectionFloor.Cloud);
        }

        return floors;
    }

    private static bool IsArkansasLabel(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return false;
        }

        var normalized = IntelTextAlgorithms.NormalizeWhitespace(value);
        return normalized.Equals("AR", StringComparison.OrdinalIgnoreCase)
            || normalized.Equals("STATE:AR", StringComparison.OrdinalIgnoreCase)
            || IntelEntityExtractor.ContainsArkansas(normalized);
    }

    private static CandidateScore? FindBestCandidate(
        IEnumerable<IntelWorkingItem> candidates,
        IReadOnlySet<IntelWorkingItem> selectedSet,
        int selectedTokens,
        IntelPreprocessorOptions options,
        IReadOnlyList<double> maximumSimilarities,
        IReadOnlyDictionary<IntelWorkingItem, int> vectorIndexes)
    {
        CandidateScore? best = null;
        foreach (var item in candidates)
        {
            if (selectedSet.Contains(item)
                || item.PromptText.Length == 0
                || item.EstimatedTokens > options.MaxOutputTokens - selectedTokens)
            {
                continue;
            }

            var score = options.MmrLambda * item.QueryRelevance
                - (1d - options.MmrLambda) * maximumSimilarities[vectorIndexes[item]];
            if (best is null
                || score > best.Value.Score
                || (score.Equals(best.Value.Score)
                    && string.Compare(item.Id, best.Value.Item.Id, StringComparison.Ordinal) < 0))
            {
                best = new CandidateScore(item, score);
            }
        }

        return best;
    }

    private static void UpdateMaximumSimilarities(
        IntelWorkingItem selectedItem,
        IReadOnlyList<IntelWorkingItem> orderedItems,
        IReadOnlySet<IntelWorkingItem> selectedSet,
        IReadOnlyList<Dictionary<string, double>> vectors,
        IReadOnlyDictionary<IntelWorkingItem, int> vectorIndexes,
        double[] maximumSimilarities)
    {
        var selectedVector = vectors[vectorIndexes[selectedItem]];
        foreach (var item in orderedItems)
        {
            if (selectedSet.Contains(item))
            {
                continue;
            }

            var index = vectorIndexes[item];
            var similarity = IntelTfidfVectorizer.Cosine(selectedVector, vectors[index]);
            maximumSimilarities[index] = Math.Max(maximumSimilarities[index], similarity);
        }
    }

    private static double QueryRelevance(IntelWorkingItem item, string query)
    {
        var queryTerms = IntelTextAlgorithms.Tokenize(query)
            .Distinct(StringComparer.Ordinal)
            .OrderBy(value => value, StringComparer.Ordinal)
            .ToArray();
        var baseRelevance = Math.Clamp(item.RelevanceScore ?? 0.5d, 0d, 1d);
        if (queryTerms.Length == 0)
        {
            return baseRelevance;
        }

        var itemTerms = new HashSet<string>(
            IntelTextAlgorithms.Tokenize(BuildVectorText(item)),
            StringComparer.Ordinal);
        var matchedTerms = queryTerms.Count(term => itemTerms.Contains(term));
        var coverage = matchedTerms / (double)queryTerms.Length;
        var titleTerms = new HashSet<string>(
            IntelTextAlgorithms.Tokenize(item.Title),
            StringComparer.Ordinal);
        var titleCoverage = queryTerms.Count(term => titleTerms.Contains(term))
            / (double)queryTerms.Length;

        return Math.Clamp(
            coverage * 0.8d + titleCoverage * 0.15d + baseRelevance * 0.05d,
            0d,
            1d);
    }

    private static string BuildVectorText(IntelWorkingItem item) =>
        string.Join(
            '\n',
            item.PromptText,
            string.Join(' ', item.CveIds),
            string.Join(' ', item.EntityTags),
            string.Join(' ', item.Tags));

    private static int GetMinimum(IntelPreprocessorOptions options, IntelSelectionFloor floor) =>
        floor switch
        {
            IntelSelectionFloor.OtIcs => options.MinimumOtIcsItems,
            IntelSelectionFloor.ArkansasHazard => options.MinimumArkansasHazardItems,
            IntelSelectionFloor.Kev => options.MinimumKevItems,
            IntelSelectionFloor.Cloud => options.MinimumCloudItems,
            _ => 0
        };

    private readonly record struct CandidateScore(IntelWorkingItem Item, double Score);
}
