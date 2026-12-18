using System.Globalization;
using System.Text.RegularExpressions;
using NocIfc.Domain.Dashboard;

namespace NocIfc.Application.Features.Dashboard;

public static class CisRiskAssessmentFormatter
{
    private static readonly Regex NamedLevelClaim = new(
        @"(?<scope>unified|global(?:\s+(?:cyber|physical|overall))?|internal|cyber|physical)?\s*:?[\t ]*(?:CIS\s+)?(?:(?:risk|threat)\s+)?(?:level|rating|score)\s*(?:is|:|=)?\s*(?:[-+]?\d+\s*(?:\||,|;|:)\s*)?(?<level>GREEN|BLUE|YELLOW|ORANGE|RED)\b",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled);

    public static string Format(CisRiskAssessment assessment)
    {
        var title = assessment.Scope switch
        {
            CisRiskAssessmentScopes.Global => "Global CIS Assessment",
            CisRiskAssessmentScopes.Internal => "Internal CIS Assessment",
            CisRiskAssessmentScopes.Unified => "Unified CIS Assessment",
            CisRiskAssessmentScopes.GlobalCyber => "Global Cyber CIS Assessment",
            CisRiskAssessmentScopes.GlobalPhysical => "Global Physical CIS Assessment",
            _ => "CIS Assessment",
        };
        var lines = new List<string>
        {
            $"## {title}",
            $"Score: {Score(assessment.Score)} | Level: {assessment.Level ?? "unavailable"} | Status: {assessment.Status} | As of: {Utc(assessment.AsOf)}",
        };

        if (assessment.Components.Count > 0)
        {
            lines.Add("### Components");
            lines.AddRange(assessment.Components.Select(FormatComponent));
        }
        if (assessment.Adjustments.Count > 0)
        {
            lines.Add("### Applied scoring settings");
            lines.AddRange(assessment.Adjustments.Select(FormatAdjustment));
        }
        if (assessment.Evidence.Count > 0)
        {
            lines.Add("### Source status and evidence");
            lines.AddRange(assessment.Evidence.Take(10).Select(evidence =>
                $"- {evidence.Kind}: {evidence.Reference} — {evidence.Summary}"));
        }
        return string.Join('\n', lines);
    }

    public static bool ContainsDiagnosticOutput(string? text) =>
        !string.IsNullOrWhiteSpace(text)
        && (text.Contains("CIS Assessment", StringComparison.OrdinalIgnoreCase)
            || text.Contains("CIS score", StringComparison.OrdinalIgnoreCase)
            || text.Contains("CIS level", StringComparison.OrdinalIgnoreCase)
            || text.Contains("Applied scoring settings", StringComparison.OrdinalIgnoreCase)
            || text.Contains("Source status and evidence", StringComparison.OrdinalIgnoreCase)
            || text.Contains("source_status:", StringComparison.OrdinalIgnoreCase)
            || Regex.IsMatch(text, @"(?im)^\s*Score:\s*-?\d+\s*\|\s*Level:", RegexOptions.CultureInvariant)
            || Regex.IsMatch(text, @"(?im)^\s*(?:Global Cyber|Global Physical|Global Overall|Internal):\s*score\s*-?\d+", RegexOptions.CultureInvariant));

    public static bool HasConflictingLevelClaim(string text, CisRiskAssessment assessment)
    {
        foreach (Match match in NamedLevelClaim.Matches(text))
        {
            var scope = match.Groups["scope"].Value.Trim().ToLowerInvariant().Replace(' ', '_');
            var expected = ExpectedLevel(scope, assessment);
            if (!string.Equals(match.Groups["level"].Value, expected, StringComparison.OrdinalIgnoreCase)) return true;
        }
        return false;
    }

    private static string? ExpectedLevel(string scope, CisRiskAssessment assessment)
    {
        if (scope.Length == 0) return assessment.Level;
        if (assessment.Scope == CisRiskAssessmentScopes.Global)
        {
            if (scope is "global" or "global_overall") return assessment.Level;
            if (scope is "cyber" or "global_cyber") return assessment.Components.FirstOrDefault(component => component.Name == "cyber")?.Level;
            if (scope is "physical" or "global_physical") return assessment.Components.FirstOrDefault(component => component.Name == "physical")?.Level;
        }
        if (assessment.Scope == CisRiskAssessmentScopes.Unified)
        {
            if (scope == "unified") return assessment.Level;
            var componentName = scope switch
            {
                "global" or "global_overall" => "global",
                "cyber" => "global_cyber",
                "physical" => "global_physical",
                "internal" => "internal",
                _ => scope,
            };
            return assessment.Components.FirstOrDefault(component => component.Name == componentName)?.Level;
        }
        return scope is "internal" or "internal_asset" ? assessment.Level : null;
    }

    private static string FormatComponent(CisRiskComponent component)
    {
        var name = component.Name switch
        {
            "cyber" => "Global Cyber",
            "physical" => "Global Physical",
            "global_cyber" => "Global Cyber",
            "global_physical" => "Global Physical",
            "global" => "Global Overall",
            "internal" => "Internal",
            _ => component.Name,
        };
        var line = $"- {name}: score {Score(component.Score)} | {component.Level ?? "unavailable"} | status={component.Status}";
        if (component.Criticality is { } criticality && component.Lethality is { } lethality)
        {
            line += $" | C={criticality} L={lethality}";
        }
        if (component.AutomaticCriticality is { } autoCriticality
            && component.AutomaticLethality is { } autoLethality
            && (autoCriticality != component.Criticality || autoLethality != component.Lethality))
        {
            line += $" | auto C={autoCriticality} L={autoLethality}";
        }
        if (component.PercentAssetsAtRisk is { } percent)
        {
            line += $" | assets at risk={percent.ToString("0.##", CultureInfo.InvariantCulture)}%";
        }
        if (component.InputCount is { } inputCount) line += $" | inputs={inputCount}";
        if (component.QualifyingEventGroupCount is { } qualifying) line += $" | qualifying groups={qualifying}";
        if (component.CriticalEventGroupCount is { } critical) line += $" | critical groups={critical}";
        return line;
    }

    private static string FormatAdjustment(CisRiskAdjustment adjustment)
    {
        var line = $"- {adjustment.Component}: mode={adjustment.Mode}; S={adjustment.SystemCountermeasures}; N={adjustment.NetworkCountermeasures}; offset={adjustment.Offset}";
        if (adjustment.CriticalityOverride is not null || adjustment.LethalityOverride is not null)
        {
            line += $"; manual C={adjustment.CriticalityOverride?.ToString(CultureInfo.InvariantCulture) ?? "—"}"
                + $" L={adjustment.LethalityOverride?.ToString(CultureInfo.InvariantCulture) ?? "—"}";
        }
        return line;
    }

    private static string Score(int? score) => score?.ToString(CultureInfo.InvariantCulture) ?? "unavailable";

    private static string Utc(DateTime value) => DateTime.SpecifyKind(value, DateTimeKind.Utc)
        .ToString("yyyy-MM-dd'T'HH:mm:ss.fff'Z'", CultureInfo.InvariantCulture);
}
