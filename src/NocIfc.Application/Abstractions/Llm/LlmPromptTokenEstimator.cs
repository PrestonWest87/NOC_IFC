using System.Text;

namespace NocIfc.Application.Abstractions.Llm;

/// <summary>
/// Conservative prompt-token estimate shared by request enforcement and application batching.
/// </summary>
public static class LlmPromptTokenEstimator
{
    public static int EstimatePromptTokens(IReadOnlyList<LlmChatMessage> messages)
    {
        ArgumentNullException.ThrowIfNull(messages);

        long estimate = 16 + messages.Count * 8L;
        foreach (var message in messages)
        {
            long asciiWordCharacters = 0;
            void FlushWord()
            {
                if (asciiWordCharacters == 0) return;
                estimate += (asciiWordCharacters + 2) / 3;
                asciiWordCharacters = 0;
            }

            foreach (var rune in message.Content.EnumerateRunes())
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
        }

        estimate = (estimate * 5 + 3) / 4;
        return (int)Math.Min(int.MaxValue, estimate);
    }
}
