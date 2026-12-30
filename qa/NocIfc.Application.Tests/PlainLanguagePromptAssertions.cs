using Xunit;

namespace NocIfc.Application.Tests;

internal static class PlainLanguagePromptAssertions
{
    private const string GuidanceMarker = "PLAIN-LANGUAGE GUIDANCE (ISO 24495-1:2023):";

    public static void AssertApplied(string prompt) =>
        Assert.Contains(GuidanceMarker, prompt, StringComparison.Ordinal);

    public static void AssertNotApplied(string prompt) =>
        Assert.DoesNotContain(GuidanceMarker, prompt, StringComparison.Ordinal);
}
