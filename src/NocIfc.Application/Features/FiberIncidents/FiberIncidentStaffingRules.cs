namespace NocIfc.Application.Features.FiberIncidents;

internal static class FiberIncidentStaffingRules
{
    public const int MaximumCrewCount = 500;
    private const int MaximumLeadCount = 20;

    public static int CrewCount(int? value)
    {
        if (value is null or <= 0 or > MaximumCrewCount)
        {
            throw new ArgumentException($"crewCount must be between 1 and {MaximumCrewCount}.");
        }
        return value.Value;
    }

    public static IReadOnlyList<string> LeadNames(IReadOnlyList<string?>? values)
    {
        if (values is null || values.Count == 0 || values.Count > MaximumLeadCount)
        {
            throw new ArgumentException($"At least one lead name is required; at most {MaximumLeadCount} may be recorded.");
        }

        var names = values.Select((value, index) => Required(value, $"leadNames[{index}]", 128)).ToArray();
        if (names.Distinct(StringComparer.OrdinalIgnoreCase).Count() != names.Length)
        {
            throw new ArgumentException("Lead names must not contain duplicates.");
        }
        return names;
    }

    public static string Required(string? value, string field, int maximum)
    {
        var normalized = value?.Trim();
        if (string.IsNullOrEmpty(normalized)) throw new ArgumentException($"{field} is required.");
        if (normalized.Length > maximum) throw new ArgumentException($"{field} must be no longer than {maximum} characters.");
        if (normalized.Any(char.IsControl)) throw new ArgumentException($"{field} cannot contain control characters.");
        return normalized;
    }
}
