using NocIfc.Application.Features.Threat;
using Xunit;

namespace NocIfc.Application.Tests;

public sealed class IocContextTextTests
{
    [Theory]
    [InlineData("...<p>Scanning from <b>203.0.113.45</b> observed</p>...", "...Scanning from 203.0.113.45 observed...")]
    [InlineData("...ss=\"intro\">Payload at evil.example.net &amp; mirrors<br/>more <a href=\"https://x...", "...Payload at evil.example.net & mirrors more...")]
    [InlineData("...<script>alert(1)</script>CVE-2026-1234 exploited...", "...CVE-2026-1234 exploited...")]
    [InlineData("...literal &lt;b&gt; text and 5 > 3...", "...literal <b> text and 5 > 3...")]
    [InlineData("...line one\r\n\tline two...", "...line one line two...")]
    [InlineData("...<div></div>...", "Context unavailable.")]
    public void StripsMarkupDecodesEntitiesAndKeepsEllipses(string raw, string expected) =>
        Assert.Equal(expected, IocContextText.Normalize(raw));

    [Fact]
    public void LeavesMissingContextAlone()
    {
        Assert.Null(IocContextText.Normalize(null));
        Assert.Equal("Plain context", IocContextText.Normalize("Plain context"));
    }

    [Fact]
    public void ExtractorStoresPlainTextContext()
    {
        var indicators = EnterpriseIocExtractor.Extract("<p>Attackers used <strong>203.0.113.45</strong> &amp; <a href=\"https://evil.example.net/x\">a staging host</a>.</p>");
        Assert.NotEmpty(indicators);
        Assert.All(indicators, item =>
        {
            Assert.DoesNotContain("<", item.Context, StringComparison.Ordinal);
            Assert.DoesNotContain("&amp;", item.Context, StringComparison.Ordinal);
        });
    }
}
