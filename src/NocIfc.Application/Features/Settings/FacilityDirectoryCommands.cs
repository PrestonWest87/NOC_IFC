using NocIfc.Application.Abstractions.Settings;
using NocIfc.Domain.Identity;
using NocIfc.Domain.Settings;

namespace NocIfc.Application.Features.Settings;

public sealed record MonitoredLocationImportRow(
    string? Name,
    double? Latitude,
    double? Longitude,
    string? Type,
    string? LocationType,
    string? District,
    string? Priority);

public sealed record MonitoredLocationEditRow(
    int? Id,
    string? Name,
    string? LocationType,
    string? Type,
    string? District,
    string? Priority,
    double? Latitude,
    double? Longitude);

public sealed record SiteContactInput(string? Name, string? Phone, string? Email);

public sealed class FacilityDirectoryCommands(IFacilityDirectoryStore facilities)
{
    public async Task<IReadOnlyList<MonitoredLocationEntry>> GetLocationsAsync(
        AuthenticatedUser user,
        CancellationToken cancellationToken)
    {
        var locations = await facilities.GetLocationsAsync(cancellationToken);
        return user.IsAdministrator
            ? locations
            : locations.Where(location => user.AllowedSiteTypes.Contains(location.LocationType, StringComparer.Ordinal)).ToArray();
    }

    public Task<IReadOnlyList<MonitoredLocationEntry>> GetAdminLocationsAsync(CancellationToken cancellationToken) =>
        facilities.GetAdminLocationsAsync(cancellationToken);

    public Task<IReadOnlyList<MonitoredLocationContactEntry>?> GetSiteContactsAsync(
        int locationId,
        CancellationToken cancellationToken) =>
        facilities.GetSiteContactsAsync(locationId, cancellationToken);

    public async Task<IReadOnlyList<MonitoredLocationContactEntry>?> ReplaceSiteContactsAsync(
        int locationId,
        IReadOnlyList<SiteContactInput> contacts,
        CancellationToken cancellationToken)
    {
        if (contacts.Count > 50)
        {
            throw new ArgumentException("A site can have at most 50 contacts.");
        }
        var normalized = contacts.Select(contact => new MonitoredLocationContactValue(
            SiteContactRules.NormalizeOptional("name", contact.Name),
            SiteContactRules.NormalizeOptional("phone", contact.Phone),
            SiteContactRules.NormalizeOptional("email", contact.Email)))
            .Where(contact => contact.Name is not null || contact.Phone is not null || contact.Email is not null)
            .ToArray();
        return await facilities.ReplaceSiteContactsAsync(locationId, normalized, cancellationToken);
    }

    public Task<int> ImportLocationsAsync(
        IReadOnlyList<MonitoredLocationImportRow> locations,
        string mode,
        AuthenticatedUser actor,
        CancellationToken cancellationToken)
    {
        if (mode is not ("add" or "upsert" or "replace"))
        {
            throw new ArgumentException("mode must be 'add', 'upsert', or 'replace'.");
        }
        for (var index = 0; index < locations.Count; index++)
        {
            var row = locations[index];
            LocationRules.Validate(index, row.Name, row.Latitude, row.Longitude, row.Priority);
        }
        return facilities.ImportLocationsAsync(locations, mode, actor, cancellationToken);
    }

    public Task UpdateLocationsAsync(
        IReadOnlyList<MonitoredLocationEditRow> locations,
        IReadOnlyCollection<int> removeIds,
        AuthenticatedUser actor,
        CancellationToken cancellationToken)
    {
        for (var index = 0; index < locations.Count; index++)
        {
            var row = locations[index];
            LocationRules.Validate(index, row.Name, row.Latitude, row.Longitude, row.Priority);
            if (row.Id is null && (string.IsNullOrWhiteSpace(row.Name) || row.Latitude is null || row.Longitude is null))
            {
                throw new ArgumentException($"Row {index + 1}: a new location needs a name, latitude, and longitude.");
            }
        }
        return facilities.UpdateLocationsAsync(locations, removeIds, actor, cancellationToken);
    }
}

public static class LocationRules
{
    // Priority stays free text after the level ("P3", "P3-Moderate", "P3 - MODERATE" all exist in data).
    private static readonly System.Text.RegularExpressions.Regex PriorityPattern = new(
        @"^\s*P[1-5](?![0-9])", System.Text.RegularExpressions.RegexOptions.IgnoreCase | System.Text.RegularExpressions.RegexOptions.CultureInvariant);

    public static void Validate(int index, string? name, double? latitude, double? longitude, string? priority)
    {
        var label = string.IsNullOrWhiteSpace(name) ? $"Row {index + 1}" : $"Row {index + 1} ({name.Trim()})";
        if (latitude is { } lat && (double.IsNaN(lat) || lat is < -90 or > 90))
        {
            throw new ArgumentException($"{label}: latitude must be between -90 and 90.");
        }
        if (longitude is { } lon && (double.IsNaN(lon) || lon is < -180 or > 180))
        {
            throw new ArgumentException($"{label}: longitude must be between -180 and 180.");
        }
        if (!string.IsNullOrWhiteSpace(priority) && !PriorityPattern.IsMatch(priority))
        {
            throw new ArgumentException($"{label}: priority must start with P1 to P5 (for example P3 or P3-Moderate).");
        }
    }
}
