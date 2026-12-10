namespace NocIfc.Domain.Dashboard;

public static class CisRiskAssessmentScopes
{
    public const string GlobalCyber = "global_cyber";
    public const string GlobalPhysical = "global_physical";
    public const string Global = "global";
    public const string Internal = "internal";
    public const string Unified = "unified";
}

public static class CisRiskAssessmentStatuses
{
    public const string Complete = "complete";
    public const string Partial = "partial";
    public const string Unavailable = "unavailable";
}

public static class CisRiskLevelMapper
{
    public static string FromScore(int score)
    {
        if (score is < -8 or > 8)
        {
            throw new ArgumentOutOfRangeException(nameof(score), "CIS scores must be between -8 and 8.");
        }

        return score switch
        {
            >= 6 => "RED",
            >= 3 => "ORANGE",
            >= -1 => "YELLOW",
            >= -4 => "BLUE",
            _ => "GREEN",
        };
    }
}

public static class CisRiskScoreCalculator
{
    public static int Calculate(int criticality, int lethality, int systemCountermeasures, int networkCountermeasures, int offset = 0)
    {
        if (criticality is < 1 or > 5) throw new ArgumentOutOfRangeException(nameof(criticality));
        if (lethality is < 1 or > 5) throw new ArgumentOutOfRangeException(nameof(lethality));
        if (systemCountermeasures is < 1 or > 5) throw new ArgumentOutOfRangeException(nameof(systemCountermeasures));
        if (networkCountermeasures is < 1 or > 5) throw new ArgumentOutOfRangeException(nameof(networkCountermeasures));

        return (int)Math.Clamp(
            (long)criticality + lethality - systemCountermeasures - networkCountermeasures + offset,
            -8L,
            8L);
    }
}

public sealed record CisRiskAssessment(
    string Scope,
    int? Score,
    string? Level,
    string Status,
    DateTime AsOf,
    IReadOnlyList<CisRiskEvidence> Evidence,
    IReadOnlyList<CisRiskComponent> Components,
    IReadOnlyList<CisRiskAdjustment> Adjustments);

public sealed record CisRiskEvidence(string Kind, string Reference, string Summary, DateTime? OccurredAt = null);

public sealed record CisRiskComponent(
    string Name,
    int? Criticality,
    int? Lethality,
    int? AutomaticCriticality = null,
    int? AutomaticLethality = null,
    int? Score = null,
    string? Level = null,
    string Status = CisRiskAssessmentStatuses.Complete,
    int? InputCount = null,
    int? QualifyingEventGroupCount = null,
    int? CriticalEventGroupCount = null,
    double? PercentAssetsAtRisk = null,
    IReadOnlyDictionary<string, int>? InputCounts = null);

public sealed record CisRiskAdjustment(
    string Component,
    string Mode,
    int SystemCountermeasures,
    int NetworkCountermeasures,
    int? CriticalityOverride,
    int? LethalityOverride,
    int Offset);
