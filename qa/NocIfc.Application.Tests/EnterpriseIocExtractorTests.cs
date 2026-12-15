using NocIfc.Application.Features.Threat;
using Xunit;

namespace NocIfc.Application.Tests;

public sealed class EnterpriseIocExtractorTests
{
    [Fact]
    public void RefangsAndExtractsUniqueTypedPublicIndicatorsWithContext()
    {
        var raw = "hxxps://malicious[.]example.net/campaign CVE-2026-12345 T1059 admin@evil.test 1.2.3.4 10.1.2.3 8.8.8.8";

        var indicators = EnterpriseIocExtractor.Extract(raw);

        Assert.Contains(indicators, item => item.Type == "URL" && item.Indicator == "http://malicious.example.net/campaign");
        Assert.DoesNotContain(indicators, item => item.Type == "Domain" && item.Indicator == "malicious.example.net");
        Assert.Contains(indicators, item => item.Type == "CVE" && item.Indicator == "CVE-2026-12345");
        Assert.Contains(indicators, item => item.Type == "MITRE ATT&CK" && item.Indicator == "T1059");
        Assert.Contains(indicators, item => item.Type == "Email" && item.Indicator == "admin@evil.test");
        Assert.Contains(indicators, item => item.Type == "IPv4" && item.Indicator == "1.2.3.4");
        Assert.DoesNotContain(indicators, item => item.Type == "IPv4" && item.Indicator is "10.1.2.3" or "8.8.8.8");
        Assert.All(indicators, item => Assert.StartsWith("...", item.Context));
    }

    [Fact]
    public void UsesThePythonSpecialAddressExceptionsForIpv4AndIpv6()
    {
        const string teredo = "2001:0000:0000:0000:0000:0000:0000:0001";
        const string globalAnycast = "2001:0001:0000:0000:0000:0000:0000:0001";
        var indicators = EnterpriseIocExtractor.Extract(
            $"192.0.0.9 192.2.0.1 100.64.0.1 001.002.003.004 {teredo} {globalAnycast}");

        Assert.Contains(indicators, item => item.Type == "IPv4" && item.Indicator == "192.0.0.9");
        Assert.Contains(indicators, item => item.Type == "IPv4" && item.Indicator == "192.2.0.1");
        Assert.Contains(indicators, item => item.Type == "IPv4" && item.Indicator == "100.64.0.1");
        Assert.DoesNotContain(indicators, item => item.Type == "IPv4" && item.Indicator == "001.002.003.004");
        Assert.DoesNotContain(indicators, item => item.Type == "IPv6" && item.Indicator == teredo);
        Assert.Contains(indicators, item => item.Type == "IPv6" && item.Indicator == globalAnycast);
    }

    [Fact]
    public void ReadsOnlyUpperCaseSpelledOutDefangsAndSkipsAdvisoryPublisherDomains()
    {
        var indicators = EnterpriseIocExtractor.Extract(
            "See the ICS webpage at cisa.gov for details. Contact admin AT evil-c2 DOT net or ops[at]bad-actor.ru.");

        Assert.DoesNotContain(indicators, item => item.Indicator!.Contains("cisa.gov", StringComparison.Ordinal));
        Assert.Contains(indicators, item => item.Type == "Email" && item.Indicator == "admin@evil-c2.net");
        Assert.Contains(indicators, item => item.Type == "Email" && item.Indicator == "ops@bad-actor.ru");
    }
}
