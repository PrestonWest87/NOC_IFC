using System.Reflection;
using NocIfc.Application.Features.AIOps;
using NocIfc.Application.Features.FiberIncidents;
using Xunit;

namespace NocIfc.Application.Tests;

public sealed class FinalBriefPromptCoverageTests
{
    [Theory]
    [InlineData(typeof(AiopsSitrepQueries), "SystemPrompt")]
    [InlineData(typeof(FiberIncidentBriefCommands), "SystemPrompt")]
    public void StaticReaderFacingPromptsIncludeSharedGuidance(Type promptOwner, string fieldName)
    {
        var field = promptOwner.GetField(fieldName, BindingFlags.NonPublic | BindingFlags.Static);

        Assert.NotNull(field);
        PlainLanguagePromptAssertions.AssertApplied(Assert.IsType<string>(field.GetValue(null)));
    }
}
