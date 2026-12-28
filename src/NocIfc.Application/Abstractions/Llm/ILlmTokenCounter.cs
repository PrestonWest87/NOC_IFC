namespace NocIfc.Application.Abstractions.Llm;

public interface ILlmTokenCounter
{
    int CountTextTokens(string text, string? modelName = null);
    int CountChatTokens(string systemPrompt, string userPrompt, string? modelName = null);
}
