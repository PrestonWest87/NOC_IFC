using NocIfc.Application.Features.AIOps;
using NocIfc.Domain.Threat;
using Xunit;

namespace NocIfc.Application.Tests;

public sealed class KevAuditStructuredOutputTests
{
    [Fact]
    public void ParsesEveryExpectedRecordExactlyOnce()
    {
        var records = new[]
        {
            new CisaKevEntry(1, "CVE-2026-1234", "Vendor Alpha", "Router", "RCE", null, null, null, null),
            new CisaKevEntry(2, "CVE-2026-5678", "Vendor Beta", "Switch", "Privilege escalation", null, null, null, null),
        };
        const string output = """
            {"decisions":[
              {"record_id":1,"cve_id":"CVE-2026-1234","matches_internal_stack":true,"rationale":"Vendor Alpha matches.","citation":"CISA-KEV:1"},
              {"record_id":2,"cve_id":"CVE-2026-5678","matches_internal_stack":false,"rationale":"No stack product matches.","citation":"CISA-KEV:2"}
            ]}
            """;

        var valid = KevAuditStructuredOutput.TryParseBatch(output, records, out var decisions);

        Assert.True(valid);
        Assert.Collection(
            decisions,
            first =>
            {
                Assert.Equal(1, first.RecordId);
                Assert.True(first.MatchesInternalStack);
            },
            second =>
            {
                Assert.Equal(2, second.RecordId);
                Assert.False(second.MatchesInternalStack);
            });
    }

    [Theory]
    [InlineData("""{"decisions":[]}""")]
    [InlineData("""{"decisions":[{"record_id":1,"cve_id":"CVE-2026-1234","matches_internal_stack":false,"rationale":"No match.","citation":"CISA-KEV:2"}]}""")]
    [InlineData("""{"decisions":[{"record_id":1,"cve_id":"CVE-2026-1234","matches_internal_stack":false,"rationale":"No match.","citation":"CISA-KEV:1"},{"record_id":1,"cve_id":"CVE-2026-1234","matches_internal_stack":false,"rationale":"Duplicate.","citation":"CISA-KEV:1"}]}""")]
    [InlineData("""{"decisions":[{"record_id":1,"cve_id":"CVE-2026-9999","matches_internal_stack":false,"rationale":"No match.","citation":"CISA-KEV:1"}]}""")]
    [InlineData("""{"decisions":[{"record_id":1,"cve_id":"CVE-2026-1234","matches_internal_stack":false,"rationale":"No match.","citation":"CISA-KEV:1","clear":true}]}""")]
    public void RejectsIncompleteOrMismatchedRecordDecisions(string output)
    {
        var records = new[]
        {
            new CisaKevEntry(1, "CVE-2026-1234", "Vendor Alpha", "Router", "RCE", null, null, null, null),
        };

        Assert.False(KevAuditStructuredOutput.TryParseBatch(output, records, out _));
    }

    [Fact]
    public void ValidatesReductionArraysAndSummaryCitations()
    {
        var expected =
            new[] { new KevAuditDecision(1, "CVE-2026-1234", true, "Vendor Alpha matches.", "CISA-KEV:1") };
        const string output = """
            {"summary":"CVE-2026-1234 affects Vendor Alpha. [CISA-KEV:1]","record_ids":[1],"cve_ids":["CVE-2026-1234"],"citations":["CISA-KEV:1"]}
            """;

        Assert.True(KevAuditStructuredOutput.TryParseReduction(output, expected, out var reduction));
        Assert.Contains("Vendor Alpha", reduction.Summary, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("""{"summary":"CVE-2026-1234 affects Vendor Alpha. [CISA-KEV:1]","record_ids":[],"cve_ids":["CVE-2026-1234"],"citations":["CISA-KEV:1"]}""")]
    [InlineData("""{"summary":"CVE-2026-9999 affects a router. [CISA-KEV:99]","record_ids":[1],"cve_ids":["CVE-2026-1234"],"citations":["CISA-KEV:1"]}""")]
    [InlineData("""{"summary":"CVE-2026-1234 affects Vendor Alpha.","record_ids":[1],"cve_ids":["CVE-2026-1234"],"citations":["CISA-KEV:1"]}""")]
    [InlineData("""{"summary":"CVE-2026-1234 affects Vendor Alpha. [CISA-KEV:1]","record_ids":[1],"cve_ids":["CVE-2026-9999"],"citations":["CISA-KEV:1"]}""")]
    public void RejectsReductionOutputWithoutExactCitationCoverage(string output)
    {
        var expected =
            new[] { new KevAuditDecision(1, "CVE-2026-1234", true, "Vendor Alpha matches.", "CISA-KEV:1") };

        Assert.False(KevAuditStructuredOutput.TryParseReduction(output, expected, out _));
    }
}
