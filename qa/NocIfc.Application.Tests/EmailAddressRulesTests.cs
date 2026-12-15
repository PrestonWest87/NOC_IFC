using NocIfc.Application.Features.Identity;
using NocIfc.Application.Features.OperationalEmail;
using Xunit;

namespace NocIfc.Application.Tests;

public sealed class EmailAddressRulesTests
{
    [Fact]
    public void OperationalEmailRecipientsHaveNoCountLimit()
    {
        var addresses = Enumerable.Range(1, 500).Select(index => $"carrier{index}@example.com").ToArray();

        var parsed = OperationalEmailRules.NormalizeRecipients(string.Join("; ", addresses) + ", CARRIER1@example.com");

        Assert.Equal(addresses, parsed);
    }

    [Fact]
    public void ParseListRejectsInvalidAddressesAndHonorsAnExplicitLimit()
    {
        Assert.Empty(EmailAddressRules.ParseList("  "));
        Assert.Throws<ArgumentException>(() => EmailAddressRules.ParseList("ok@example.com, not-an-address"));
        Assert.Throws<ArgumentException>(() => EmailAddressRules.ParseList("a@example.com\nb@example.com"));
        Assert.Equal(2, EmailAddressRules.ParseList("a@example.com, b@example.com", maxCount: 2).Length);
        var error = Assert.Throws<ArgumentException>(() =>
            EmailAddressRules.ParseList("a@example.com, b@example.com, c@example.com", maxCount: 2));
        Assert.Equal("A maximum of 2 recipients is allowed.", error.Message);
    }
}
