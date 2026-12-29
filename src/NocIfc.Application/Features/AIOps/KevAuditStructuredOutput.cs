using System.Text.Json;
using NocIfc.Domain.Threat;

namespace NocIfc.Application.Features.AIOps;

public sealed record KevAuditDecision(
    int RecordId,
    string CveId,
    bool MatchesInternalStack,
    string Rationale,
    string Citation);

public sealed record KevAuditReduction(
    string Summary,
    IReadOnlyList<int> RecordIds,
    IReadOnlyList<string> CveIds,
    IReadOnlyList<string> Citations);

/// <summary>
/// Parses and validates a complete structured model decision set before the application can report CLEAR.
/// </summary>
public static class KevAuditStructuredOutput
{
    private const int MaximumResponseCharacters = 64_000;
    private const int MaximumRationaleCharacters = 1_000;
    private const int MaximumSummaryCharacters = 8_000;
    private const string RootProperty = "decisions";
    private static readonly HashSet<string> ReductionProperties =
        ["summary", "record_ids", "cve_ids", "citations"];
    private static readonly HashSet<string> DecisionProperties =
        ["record_id", "cve_id", "matches_internal_stack", "rationale", "citation"];
    private static readonly System.Text.RegularExpressions.Regex CveCitationPattern = new(
        @"\bCVE-\d{4}-\d+\b",
        System.Text.RegularExpressions.RegexOptions.IgnoreCase
            | System.Text.RegularExpressions.RegexOptions.CultureInvariant
            | System.Text.RegularExpressions.RegexOptions.Compiled);
    private static readonly System.Text.RegularExpressions.Regex RecordCitationPattern = new(
        @"\bCISA-KEV:\d+\b",
        System.Text.RegularExpressions.RegexOptions.CultureInvariant
            | System.Text.RegularExpressions.RegexOptions.Compiled);

    public static bool TryParseBatch(
        string? content,
        IReadOnlyList<CisaKevEntry> expectedRecords,
        out IReadOnlyList<KevAuditDecision> decisions)
    {
        decisions = Array.Empty<KevAuditDecision>();
        if (string.IsNullOrWhiteSpace(content)
            || content.Length > MaximumResponseCharacters
            || expectedRecords.Count == 0
            || expectedRecords.Any(record => record.Id <= 0 || string.IsNullOrWhiteSpace(record.CveId))
            || expectedRecords.Select(record => record.Id).Distinct().Count() != expectedRecords.Count)
        {
            return false;
        }

        JsonDocument document;
        try
        {
            document = JsonDocument.Parse(content, new JsonDocumentOptions
            {
                AllowTrailingCommas = false,
                CommentHandling = JsonCommentHandling.Disallow,
                MaxDepth = 8,
            });
        }
        catch (JsonException)
        {
            return false;
        }

        using (document)
        {
            var root = document.RootElement;
            if (root.ValueKind != JsonValueKind.Object
                || root.EnumerateObject().Count() != 1
                || !root.TryGetProperty(RootProperty, out var decisionsElement)
                || decisionsElement.ValueKind != JsonValueKind.Array
                || decisionsElement.GetArrayLength() != expectedRecords.Count)
            {
                return false;
            }

            var expectedById = expectedRecords.ToDictionary(record => record.Id);
            var parsedById = new Dictionary<int, KevAuditDecision>();
            foreach (var element in decisionsElement.EnumerateArray())
            {
                if (!TryParseDecision(element, expectedById, out var decision)
                    || !parsedById.TryAdd(decision.RecordId, decision))
                {
                    return false;
                }
            }

            if (parsedById.Count != expectedById.Count
                || expectedById.Keys.Any(recordId => !parsedById.ContainsKey(recordId)))
            {
                return false;
            }

            decisions = expectedRecords.Select(record => parsedById[record.Id]).ToArray();
            return true;
        }
    }

    public static bool TryParseReduction(
        string? content,
        IReadOnlyList<KevAuditDecision> expectedMatches,
        out KevAuditReduction reduction)
    {
        reduction = null!;
        if (string.IsNullOrWhiteSpace(content)
            || content.Length > MaximumResponseCharacters
            || expectedMatches.Count == 0
            || expectedMatches.Select(match => match.RecordId).Distinct().Count() != expectedMatches.Count
            || expectedMatches.Any(match => match.RecordId <= 0
                || string.IsNullOrWhiteSpace(match.CveId)
                || !string.Equals(match.Citation, CitationFor(match.RecordId), StringComparison.Ordinal)))
        {
            return false;
        }

        JsonDocument document;
        try
        {
            document = JsonDocument.Parse(content, new JsonDocumentOptions
            {
                AllowTrailingCommas = false,
                CommentHandling = JsonCommentHandling.Disallow,
                MaxDepth = 8,
            });
        }
        catch (JsonException)
        {
            return false;
        }

        using (document)
        {
            var root = document.RootElement;
            if (root.ValueKind != JsonValueKind.Object)
            {
                return false;
            }

            var properties = root.EnumerateObject().Select(property => property.Name).ToArray();
            if (properties.Length != ReductionProperties.Count
                || properties.Distinct(StringComparer.Ordinal).Count() != ReductionProperties.Count
                || properties.Any(property => !ReductionProperties.Contains(property))
                || !TryGetString(root, "summary", out var summary)
                || summary.Length > MaximumSummaryCharacters
                || !TryGetIntArray(root, "record_ids", out var recordIds)
                || !TryGetStringArray(root, "cve_ids", out var cveIds)
                || !TryGetStringArray(root, "citations", out var citations))
            {
                return false;
            }

            var expectedRecordIds = expectedMatches.Select(match => match.RecordId).ToArray();
            var expectedCveIds = expectedMatches.Select(match => match.CveId).ToArray();
            var expectedCitations = expectedMatches.Select(match => match.Citation).ToArray();
            if (!recordIds.SequenceEqual(expectedRecordIds)
                || !cveIds.SequenceEqual(expectedCveIds, StringComparer.Ordinal)
                || !citations.SequenceEqual(expectedCitations, StringComparer.Ordinal))
            {
                return false;
            }

            var actualCveIds = CveCitationPattern.Matches(summary)
                .Select(match => match.Value)
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .OrderBy(value => value, StringComparer.OrdinalIgnoreCase)
                .ToArray();
            var expectedCveSet = expectedCveIds
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .OrderBy(value => value, StringComparer.OrdinalIgnoreCase)
                .ToArray();
            var actualCitations = RecordCitationPattern.Matches(summary)
                .Select(match => match.Value)
                .Distinct(StringComparer.Ordinal)
                .OrderBy(value => value, StringComparer.Ordinal)
                .ToArray();
            var expectedCitationSet = expectedCitations
                .Distinct(StringComparer.Ordinal)
                .OrderBy(value => value, StringComparer.Ordinal)
                .ToArray();
            if (!actualCveIds.SequenceEqual(expectedCveSet, StringComparer.OrdinalIgnoreCase)
                || !actualCitations.SequenceEqual(expectedCitationSet, StringComparer.Ordinal))
            {
                return false;
            }

            reduction = new KevAuditReduction(summary, recordIds, cveIds, citations);
            return true;
        }
    }

    private static bool TryParseDecision(
        JsonElement element,
        IReadOnlyDictionary<int, CisaKevEntry> expectedById,
        out KevAuditDecision decision)
    {
        decision = null!;
        if (element.ValueKind != JsonValueKind.Object
            || element.EnumerateObject().Any(property => !DecisionProperties.Contains(property.Name))
            || element.EnumerateObject().Count() != DecisionProperties.Count
            || !element.TryGetProperty("record_id", out var recordIdElement)
            || !recordIdElement.TryGetInt32(out var recordId)
            || !expectedById.TryGetValue(recordId, out var expected)
            || !TryGetString(element, "cve_id", out var cveId)
            || !string.Equals(cveId, expected.CveId, StringComparison.OrdinalIgnoreCase)
            || !element.TryGetProperty("matches_internal_stack", out var matchesElement)
            || matchesElement.ValueKind is not (JsonValueKind.True or JsonValueKind.False)
            || !TryGetString(element, "rationale", out var rationale)
            || rationale.Length > MaximumRationaleCharacters
            || !TryGetString(element, "citation", out var citation)
            || !string.Equals(citation, CitationFor(recordId), StringComparison.Ordinal))
        {
            return false;
        }

        decision = new KevAuditDecision(
            recordId,
            expected.CveId!,
            matchesElement.GetBoolean(),
            rationale,
            citation);
        return true;
    }

    private static bool TryGetString(JsonElement element, string propertyName, out string value)
    {
        value = string.Empty;
        if (!element.TryGetProperty(propertyName, out var property)
            || property.ValueKind != JsonValueKind.String)
        {
            return false;
        }

        value = property.GetString()?.Trim() ?? string.Empty;
        return value.Length > 0;
    }

    private static bool TryGetIntArray(
        JsonElement element,
        string propertyName,
        out IReadOnlyList<int> values)
    {
        values = Array.Empty<int>();
        if (!element.TryGetProperty(propertyName, out var array)
            || array.ValueKind != JsonValueKind.Array)
        {
            return false;
        }

        var parsed = new List<int>(array.GetArrayLength());
        foreach (var item in array.EnumerateArray())
        {
            if (!item.TryGetInt32(out var value) || value <= 0)
            {
                return false;
            }

            parsed.Add(value);
        }

        values = parsed;
        return true;
    }

    private static bool TryGetStringArray(
        JsonElement element,
        string propertyName,
        out IReadOnlyList<string> values)
    {
        values = Array.Empty<string>();
        if (!element.TryGetProperty(propertyName, out var array)
            || array.ValueKind != JsonValueKind.Array)
        {
            return false;
        }

        var parsed = new List<string>(array.GetArrayLength());
        foreach (var item in array.EnumerateArray())
        {
            if (item.ValueKind != JsonValueKind.String
                || string.IsNullOrWhiteSpace(item.GetString()))
            {
                return false;
            }

            parsed.Add(item.GetString()!.Trim());
        }

        values = parsed;
        return true;
    }

    public static string CitationFor(int recordId) =>
        $"CISA-KEV:{recordId.ToString(System.Globalization.CultureInfo.InvariantCulture)}";
}
