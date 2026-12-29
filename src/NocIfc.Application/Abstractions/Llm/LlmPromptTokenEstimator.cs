namespace NocIfc.Application.Abstractions.Llm;

/// <summary>
/// Token estimate shared by request enforcement and application batching.
/// </summary>
public static class LlmPromptTokenEstimator
{
    public static int EstimatePromptTokens(
        IReadOnlyList<LlmChatMessage> messages,
        ILlmTokenCounter? tokenCounter = null,
        string? modelName = null)
    {
        ArgumentNullException.ThrowIfNull(messages);
        var counter = tokenCounter ?? TiktokenLlmTokenCounter.Shared;
        if (messages.Count == 2
            && string.Equals(messages[0].Role, "system", StringComparison.OrdinalIgnoreCase)
            && string.Equals(messages[1].Role, "user", StringComparison.OrdinalIgnoreCase))
        {
            return counter.CountChatTokens(messages[0].Content, messages[1].Content, modelName);
        }

        long estimate = 3 + (4L * messages.Count);
        foreach (var message in messages)
        {
            estimate += counter.CountTextTokens(message.Content, modelName);
        }
        return (int)Math.Min(int.MaxValue, estimate);
    }
}
