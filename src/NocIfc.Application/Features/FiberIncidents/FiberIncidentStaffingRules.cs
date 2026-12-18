using NocIfc.Application.Features.Settings;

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

    public static (string? LeadName, string? Phone, string? Email) LeadContact(
        string? leadName,
        string? phone,
        string? email,
        string? fieldPrefix = null)
    {
        var normalizedName = OptionalContact("name", "leadName", leadName, fieldPrefix);
        var normalizedPhone = OptionalContact("phone", "phone", phone, fieldPrefix);
        var normalizedEmail = OptionalContact("email", "email", email, fieldPrefix);
        if (normalizedPhone is null && normalizedEmail is null)
        {
            throw new FiberIncidentFieldValidationException(
                [QualifyField("phone", fieldPrefix), QualifyField("email", fieldPrefix)],
                "Enter at least a phone number or an email address.");
        }
        return (normalizedName, normalizedPhone, normalizedEmail);
    }

    public static string Required(string? value, string field, int maximum)
    {
        var normalized = value?.Trim();
        if (string.IsNullOrEmpty(normalized)) throw new ArgumentException($"{field} is required.");
        if (normalized.Length > maximum) throw new ArgumentException($"{field} must be no longer than {maximum} characters.");
        if (normalized.Any(char.IsControl)) throw new ArgumentException($"{field} cannot contain control characters.");
        return normalized;
    }

    private static string? OptionalContact(string ruleField, string inputField, string? value, string? fieldPrefix)
    {
        try
        {
            return SiteContactRules.NormalizeOptional(ruleField, value);
        }
        catch (ArgumentException exception)
        {
            throw new FiberIncidentFieldValidationException([QualifyField(inputField, fieldPrefix)], exception.Message);
        }
    }

    private static string QualifyField(string field, string? prefix) =>
        string.IsNullOrWhiteSpace(prefix) ? field : $"{prefix}.{field}";
}

public sealed class FiberIncidentFieldValidationException(IReadOnlyList<string> fields, string message)
    : ArgumentException(message)
{
    public IReadOnlyList<string> Fields { get; } = fields;
}
