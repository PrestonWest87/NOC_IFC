using NocIfc.Application.Features.Reporting;
using Xunit;

namespace NocIfc.Application.Tests;

public sealed class ReportTextSanitizerTests
{
    [Fact]
    public void StripEmojiRemovesFlagsKeycapsModifiersAndJoinedSequences()
    {
        var result = ReportTextSanitizer.StripEmoji("Alert 🚨 contact 🧑🏽‍🚒 region 🇺🇸 key 1️⃣");

        Assert.Equal("Alert  contact  region  key ", result);
    }

    [Fact]
    public void StripEmojiPreservesOrdinaryReportTextAndSymbols()
    {
        const string text = "CVE-2026-1234: 82% — © NOC; ✓ → ↑; source: example.org";

        Assert.Equal(text, ReportTextSanitizer.StripEmoji(text));
    }

    [Fact]
    public void StripEmojiRemovesEmojiPresentationButKeepsTextPresentationSymbols()
    {
        Assert.Equal("Copyright ©; warning ; text warning ⚠", ReportTextSanitizer.StripEmoji(
            "Copyright ©; warning ⚠️; text warning ⚠︎"));
    }

    [Fact]
    public void StripEmojiTreatsNullAsEmpty()
    {
        Assert.Equal("", ReportTextSanitizer.StripEmoji(null));
    }
}
