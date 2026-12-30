namespace NocIfc.Application.Abstractions.Llm;

internal static class PlainLanguageBriefPromptGuidance
{
    private const string Guidance = """
        PLAIN-LANGUAGE GUIDANCE (ISO 24495-1:2023):
        - Write for the stated audience and purpose. Put the key message first, then organize supporting evidence under the required headings.
        - Use familiar words, active voice, and direct sentences. Explain necessary technical terms and abbreviations at first use, but preserve official names, IDs, values, units, and source labels.
        - Use short paragraphs and focused lists so readers can find and act on the information.
        - Separate source claims, verified facts, analysis, uncertainty, and unknowns. Keep certainty and recommendations within the evidence and task-specific rules.
        - Preserve the required structure and all material facts, detail, attribution, caveats, and requested actions. Do not remove information merely to shorten the report.
        """;

    public static string Apply(string prompt) =>
        $"{prompt.TrimEnd()}\n\n{Guidance}";
}
