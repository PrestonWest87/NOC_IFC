namespace NocIfc.Application.Abstractions.Llm;

/// <summary>
/// Plans prompt payloads against provider limits and an anti-context-rot soft cap.
/// </summary>
public sealed class LlmBatchPlanner(ILlmTokenCounter? tokenCounter = null)
{
    private const int OneSystemAndUserMessageFramingTokens = 11;
    private readonly ILlmTokenCounter counter = tokenCounter ?? TiktokenLlmTokenCounter.Shared;

    public LlmBatchPlan<T> Plan<T>(
        IReadOnlyList<PlannableUnit<T>> units,
        string systemPrompt,
        string? wrapperText,
        LlmBudgetProfile profile,
        string? modelName = null,
        int preferredMaxItemsPerBatch = 120)
    {
        ArgumentNullException.ThrowIfNull(units);
        ArgumentNullException.ThrowIfNull(systemPrompt);
        ArgumentNullException.ThrowIfNull(profile);
        profile.Validate();
        if (preferredMaxItemsPerBatch < 1)
        {
            throw new ArgumentOutOfRangeException(nameof(preferredMaxItemsPerBatch));
        }

        var inputCap = profile.SinglePassInputCapTokens;
        if (inputCap < 1)
        {
            throw new InvalidOperationException("The discovered model budget leaves no safe prompt-input capacity.");
        }
        if (units.Any(unit => string.IsNullOrWhiteSpace(unit.UnitId)
                              || unit.TokenCount < 0
                              || !double.IsFinite(unit.SalienceScore)))
        {
            throw new ArgumentException("Every planned unit must have an ID, a nonnegative token count, and a finite salience score.", nameof(units));
        }

        var systemTokens = CountNonEmpty(systemPrompt, modelName);
        var wrapperTokens = CountNonEmpty(wrapperText, modelName);
        var baseTokens = SaturatingAdd(systemTokens, wrapperTokens, OneSystemAndUserMessageFramingTokens);
        var totalUnits = units.Aggregate(0L, (total, unit) => Math.Min(int.MaxValue, total + unit.TokenCount));
        if (units.Count == 0)
        {
            return new LlmBatchPlan<T>(true, [], [], inputCap, baseTokens, 0);
        }
        var totalPromptTokens = baseTokens + totalUnits;

        if (totalPromptTokens <= inputCap && units.Count <= preferredMaxItemsPerBatch)
        {
            var ordered = OrderForAttention(units);
            return new LlmBatchPlan<T>(
                true,
                ordered,
                [ordered],
                inputCap,
                baseTokens,
                (int)totalUnits);
        }

        var perUnitCapacity = inputCap - baseTokens;
        if (perUnitCapacity < 1)
        {
            throw new InvalidOperationException(
                "The system prompt and wrapper exceed the safe input budget before evidence is added.");
        }
        foreach (var unit in units)
        {
            if (unit.TokenCount > perUnitCapacity)
            {
                throw new LlmUnitTooLargeException(unit.UnitId, unit.TokenCount, perUnitCapacity);
            }
        }

        var bins = new List<BatchBin<T>>();
        foreach (var unit in units
                     .OrderByDescending(item => item.TokenCount)
                     .ThenBy(item => item.UnitId, StringComparer.Ordinal))
        {
            var target = bins.FirstOrDefault(bin =>
                bin.RemainingTokens >= unit.TokenCount
                && bin.Units.Count < preferredMaxItemsPerBatch);
            if (target is null)
            {
                target = new BatchBin<T>(perUnitCapacity);
                bins.Add(target);
            }
            target.Add(unit);
        }

        var batches = bins
            .Select(bin => (IReadOnlyList<PlannableUnit<T>>)OrderForAttention(bin.Units))
            .ToArray();
        return new LlmBatchPlan<T>(
            false,
            OrderForAttention(units),
            batches,
            inputCap,
            baseTokens,
            (int)totalUnits);
    }

    public bool ShouldSkipReduce(
        IReadOnlyList<string> mapOutputs,
        string finalSystemPrompt,
        string deterministicContext,
        LlmBudgetProfile profile,
        string? modelName = null)
    {
        ArgumentNullException.ThrowIfNull(mapOutputs);
        ArgumentNullException.ThrowIfNull(finalSystemPrompt);
        ArgumentNullException.ThrowIfNull(deterministicContext);
        ArgumentNullException.ThrowIfNull(profile);
        profile.Validate();

        var userPrompt = string.Join("\n\n", mapOutputs.Where(output => !string.IsNullOrWhiteSpace(output)));
        if (deterministicContext.Length > 0)
        {
            userPrompt = userPrompt.Length == 0
                ? deterministicContext
                : $"{userPrompt}\n\n{deterministicContext}";
        }
        return counter.CountChatTokens(finalSystemPrompt, userPrompt, modelName)
            <= profile.SinglePassInputCapTokens;
    }

    public static IReadOnlyList<PlannableUnit<T>> OrderForAttention<T>(
        IReadOnlyList<PlannableUnit<T>> units)
    {
        ArgumentNullException.ThrowIfNull(units);
        var ranked = units
            .OrderByDescending(unit => unit.SalienceScore)
            .ThenBy(unit => unit.UnitId, StringComparer.Ordinal)
            .ToArray();
        var ordered = new PlannableUnit<T>[ranked.Length];
        var low = 0;
        var high = ranked.Length - 1;
        for (var rank = 0; rank < ranked.Length; rank++)
        {
            if (rank % 2 == 0)
            {
                ordered[low++] = ranked[rank];
            }
            else
            {
                ordered[high--] = ranked[rank];
            }
        }
        return ordered;
    }

    /// <summary>
    /// Retries only prompt/context-limit failures by recursively splitting the unit list.
    /// Every terminal result is returned to the caller, including failures, so no batch is dropped.
    /// </summary>
    public async Task<IReadOnlyList<LlmChatCompletionResult>> ExecuteWithSplitFallbackAsync<T>(
        IReadOnlyList<T> units,
        Func<IReadOnlyList<T>, Task<LlmChatCompletionResult>> execute,
        CancellationToken cancellationToken,
        int maximumSplitDepth = 8)
    {
        ArgumentNullException.ThrowIfNull(units);
        ArgumentNullException.ThrowIfNull(execute);
        if (maximumSplitDepth < 0)
        {
            throw new ArgumentOutOfRangeException(nameof(maximumSplitDepth));
        }
        if (units.Count == 0)
        {
            return [];
        }
        return await ExecuteAsync(units, 0).ConfigureAwait(false);

        async Task<IReadOnlyList<LlmChatCompletionResult>> ExecuteAsync(
            IReadOnlyList<T> current,
            int depth)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var result = await execute(current).ConfigureAwait(false);
            if (result.Success
                || !IsPromptLimitFailure(result)
                || current.Count < 2
                || depth >= maximumSplitDepth)
            {
                return [result];
            }

            var middle = current.Count / 2;
            var left = await ExecuteAsync(current.Take(middle).ToArray(), depth + 1).ConfigureAwait(false);
            var right = await ExecuteAsync(current.Skip(middle).ToArray(), depth + 1).ConfigureAwait(false);
            return left.Concat(right).ToArray();
        }
    }

    private int CountNonEmpty(string? text, string? modelName) =>
        string.IsNullOrEmpty(text) ? 0 : counter.CountTextTokens(text, modelName);

    private static int SaturatingAdd(params int[] values)
    {
        long total = 0;
        foreach (var value in values)
        {
            total += value;
        }
        return (int)Math.Min(int.MaxValue, total);
    }

    private static bool IsPromptLimitFailure(LlmChatCompletionResult result) =>
        string.Equals(result.FinishReason, "length", StringComparison.OrdinalIgnoreCase)
        || string.Equals(result.FinishReason, "max_tokens", StringComparison.OrdinalIgnoreCase)
        || (result.Error ?? "").Contains("context", StringComparison.OrdinalIgnoreCase)
        || (result.Error ?? "").Contains("prompt limit", StringComparison.OrdinalIgnoreCase)
        || (result.Error ?? "").Contains("input limit", StringComparison.OrdinalIgnoreCase);

    private sealed class BatchBin<T>(int capacity)
    {
        public List<PlannableUnit<T>> Units { get; } = [];
        public int RemainingTokens { get; private set; } = capacity;

        public void Add(PlannableUnit<T> unit)
        {
            Units.Add(unit);
            RemainingTokens -= unit.TokenCount;
        }
    }
}
