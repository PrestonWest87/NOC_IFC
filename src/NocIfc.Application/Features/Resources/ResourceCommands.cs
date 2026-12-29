using System.Globalization;
using NocIfc.Application.Abstractions.Resources;
using NocIfc.Application.Features.Settings;
using NocIfc.Domain.Identity;
using NocIfc.Domain.Resources;

namespace NocIfc.Application.Features.Resources;

public sealed record EquipmentInput(
    string? Name,
    string? Category,
    string? Status,
    string? StatusDescription,
    string? LocationKind,
    int? SiteId,
    int? TechId,
    string? OffsiteCustodian,
    bool? IsPermanent = null);

/// <param name="OffDutyUntil">Central wall time supplied without an offset; normalized to UTC for storage.</param>
public sealed record PersonnelInput(
    string? Name,
    string? Email,
    string? Phone,
    string? Status,
    string? SiteKind,
    int? SiteId,
    DateTime? OffDutyUntil = null);

/// <summary>Rows read from an import CSV, and how many of them created or updated a record.</summary>
public sealed record ResourceImportResult(int ImportedRows, int Added, int Updated);

/// <summary>An allocation change: status and location only. Name, category, and contact stay as recorded.</summary>
public sealed record EquipmentAssignment(
    string? Status, string? StatusDescription, string? LocationKind, int? SiteId, int? TechId, string? OffsiteCustodian);

public sealed record PersonnelAssignment(string? Status, string? SiteKind, int? SiteId, DateTime? OffDutyUntil = null);

/// <summary>
/// Resource Management use cases. Validation and the status/location rules live here (READY is
/// allowed anywhere); deletes that strand equipment return it to CAMPUS in the store. The SQLite
/// CHECK constraints on <c>equipment</c> and <c>personnel</c> repeat them as a backstop. Callers
/// authorize first (reads need the page grant; record edits need Manage Resources; assignments need Allocate or Manage Resources).
/// </summary>
public sealed class ResourceCommands(IResourceStore store)
{
    public const string Campus = "CAMPUS";
    public const string Site = "SITE";
    public const string Remote = "REMOTE";
    public const string Tech = "TECH";
    public const string Offsite = "OFFSITE";

    public static readonly IReadOnlyList<string> EquipmentLocationKinds = [Campus, Site, Tech, Offsite];
    public static readonly IReadOnlyList<string> PersonnelSiteKinds = [Campus, Site, Remote];

    private const int MaxDescriptionLength = 4000;
    public const int MaxSiteNoteLength = 500;
    private const int MaxImportRows = 1000;

    /// <summary>CSV columns matching the Admin export. <c>site</c> and <c>tech</c> are names; personnel <c>site_kind</c> distinguishes REMOTE from site locations.</summary>
    public static readonly IReadOnlyList<string> EquipmentCsvColumns =
        ["id", "name", "category", "status", "status_description", "location_kind", "site", "tech", "offsite_custodian", "is_permanent"];
    public static readonly IReadOnlyList<string> PersonnelCsvColumns =
        ["id", "name", "email", "phone", "status", "site_kind", "site", "off_duty_until"];

    public Task<IReadOnlyList<EquipmentEntry>> GetEquipmentAsync(CancellationToken cancellationToken) =>
        store.GetEquipmentAsync(cancellationToken);

    public Task<EquipmentEntry> CreateEquipmentAsync(EquipmentInput input, AuthenticatedUser actor, CancellationToken cancellationToken) =>
        store.CreateEquipmentAsync(NormalizeEquipment(input), actor, cancellationToken);

    public async Task<EquipmentEntry> UpdateEquipmentAsync(
        int id, EquipmentInput input, AuthenticatedUser actor, CancellationToken cancellationToken) =>
        await store.UpdateEquipmentAsync(id, NormalizeEquipment(input), actor, cancellationToken)
        ?? throw new KeyNotFoundException("Equipment not found.");

    public async Task DeleteEquipmentAsync(int id, AuthenticatedUser actor, CancellationToken cancellationToken)
    {
        if (!await store.DeleteEquipmentAsync(id, actor, cancellationToken))
        {
            throw new KeyNotFoundException("Equipment not found.");
        }
    }

    public Task<IReadOnlyList<PersonnelEntry>> GetPersonnelAsync(CancellationToken cancellationToken) =>
        store.GetPersonnelAsync(cancellationToken);

    public Task<PersonnelEntry> CreatePersonnelAsync(PersonnelInput input, AuthenticatedUser actor, CancellationToken cancellationToken) =>
        store.CreatePersonnelAsync(NormalizePersonnel(input), actor, cancellationToken);

    public async Task<PersonnelEntry> UpdatePersonnelAsync(
        int id, PersonnelInput input, AuthenticatedUser actor, CancellationToken cancellationToken) =>
        await store.UpdatePersonnelAsync(id, NormalizePersonnel(input), actor, cancellationToken)
        ?? throw new KeyNotFoundException("Personnel record not found.");

    public async Task DeletePersonnelAsync(int id, AuthenticatedUser actor, CancellationToken cancellationToken)
    {
        if (!await store.DeletePersonnelAsync(id, actor, cancellationToken))
        {
            throw new KeyNotFoundException("Personnel record not found.");
        }
    }

    /// <summary>Returns due OFF_DUTY techs to AVAILABLE. <paramref name="nowUtc"/> is an exact UTC instant.</summary>
    public Task<int> ExpireOffDutyPersonnelAsync(DateTime nowUtc, CancellationToken cancellationToken)
    {
        if (nowUtc.Kind != DateTimeKind.Utc)
        {
            throw new ArgumentException("nowUtc must be a UTC timestamp.", nameof(nowUtc));
        }
        return store.ExpireOffDutyPersonnelAsync(nowUtc, cancellationToken);
    }

    /// <summary>
    /// Changes where equipment is and its status. Permanent installation survives only while the item
    /// stays at the same site; moving it anywhere else clears the flag.
    /// </summary>
    // ponytail: loads the full list to find one row; add a by-id store read if the tables grow large.
    public async Task<EquipmentEntry> AssignEquipmentAsync(
        int id, EquipmentAssignment input, AuthenticatedUser actor, CancellationToken cancellationToken)
    {
        var current = (await store.GetEquipmentAsync(cancellationToken)).FirstOrDefault(entry => entry.Id == id)
            ?? throw new KeyNotFoundException("Equipment not found.");
        var stays = current.IsPermanent && input.LocationKind?.Trim().ToUpperInvariant() == Site && input.SiteId == current.SiteId;
        return await UpdateEquipmentAsync(id, new EquipmentInput(current.Name, current.Category, input.Status, input.StatusDescription,
            input.LocationKind, input.SiteId, input.TechId, input.OffsiteCustodian, stays), actor, cancellationToken);
    }

    public async Task<PersonnelEntry> AssignPersonnelAsync(
        int id, PersonnelAssignment input, AuthenticatedUser actor, CancellationToken cancellationToken)
    {
        var current = (await store.GetPersonnelAsync(cancellationToken)).FirstOrDefault(entry => entry.Id == id)
            ?? throw new KeyNotFoundException("Personnel record not found.");
        var value = NormalizePersonnel(new PersonnelInput(
            current.Name, current.Email, current.Phone, input.Status, input.SiteKind, input.SiteId, input.OffDutyUntil));
        if (input.OffDutyUntil is null && value.Status == "OFF_DUTY" && current.Status == "OFF_DUTY")
        {
            value = value with { OffDutyUntilUtc = current.OffDutyUntilUtc };
        }
        return await store.UpdatePersonnelAsync(id, value, actor, cancellationToken)
            ?? throw new KeyNotFoundException("Personnel record not found.");
    }

    /// <summary>
    /// Adds or updates equipment from CSV (<see cref="EquipmentCsvColumns"/>); nothing is deleted. A row with an
    /// <c>id</c> updates that item; otherwise a unique name match (any case) updates it and no match adds one. Every row is
    /// validated and its site and tech resolved before anything is written.
    /// </summary>
    public async Task<ResourceImportResult> ImportEquipmentAsync(string csvText, AuthenticatedUser actor, CancellationToken cancellationToken)
    {
        var sites = await store.GetSiteIdsByNameAsync(cancellationToken);
        var techs = (await store.GetPersonnelAsync(cancellationToken)).Select(tech => (tech.Id, tech.Name)).ToArray();
        var existing = (await store.GetEquipmentAsync(cancellationToken)).Select(item => (item.Id, item.Name)).ToArray();
        var types = (await store.GetEquipmentCategoriesAsync(cancellationToken)).Select(type => type.Key).ToHashSet(StringComparer.Ordinal);
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var (rows, _) = CsvRecordParser.ReadTable(csvText, "Equipment", CsvColumns(EquipmentCsvColumns),
            ["name", "category", "status", "status_description"],
            row =>
            {
                var tech = Cell(row, "tech");
                var value = NormalizeEquipment(new EquipmentInput(Cell(row, "name"), Cell(row, "category"), Cell(row, "status"),
                    Cell(row, "status_description"), Cell(row, "location_kind"), SiteId(Cell(row, "site"), sites),
                    string.IsNullOrWhiteSpace(tech) ? null : UniqueId("tech", tech.Trim(), techs) ?? throw new ArgumentException($"Tech '{tech.Trim()}' does not exist."),
                    Cell(row, "offsite_custodian"), Flag(Cell(row, "is_permanent"))));
                if (!types.Contains(value.Category))
                {
                    throw new ArgumentException($"Equipment type {value.Category} does not exist; add it in Administration first.");
                }
                return (Id: ImportTarget(Cell(row, "id"), value.Name, existing, seen), Value: value);
            },
            MaxImportRows);
        foreach (var (id, value) in rows)
        {
            // shortcut: one transaction per row, so a write failing after validation (a concurrent delete) leaves earlier rows saved; add a batch store write if that matters.
            _ = id is { } target
                ? await store.UpdateEquipmentAsync(target, value, actor, cancellationToken) ?? throw new KeyNotFoundException("Equipment not found.")
                : await store.CreateEquipmentAsync(value, actor, cancellationToken);
        }
        return Counted(rows.Select(row => row.Id));
    }

    /// <summary>Adds or updates techs from CSV (<see cref="PersonnelCsvColumns"/>), matched like <see cref="ImportEquipmentAsync"/>.</summary>
    public async Task<ResourceImportResult> ImportPersonnelAsync(string csvText, AuthenticatedUser actor, CancellationToken cancellationToken)
    {
        var sites = await store.GetSiteIdsByNameAsync(cancellationToken);
        var existingPersonnel = await store.GetPersonnelAsync(cancellationToken);
        var existing = existingPersonnel.Select(tech => (tech.Id, tech.Name)).ToArray();
        var existingById = existingPersonnel.ToDictionary(tech => tech.Id);
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var (rows, _) = CsvRecordParser.ReadTable(csvText, "Personnel", CsvColumns(PersonnelCsvColumns), ["name", "status"],
            row =>
            {
                var siteName = Cell(row, "site");
                var requestedKind = Cell(row, "site_kind");
                if (string.Equals(requestedKind?.Trim(), Remote, StringComparison.OrdinalIgnoreCase)
                    && !string.IsNullOrWhiteSpace(siteName))
                {
                    throw new ArgumentException("site must be blank when site_kind is REMOTE.");
                }

                var siteId = SiteId(siteName, sites);
                var kind = string.IsNullOrWhiteSpace(requestedKind)
                    ? siteId is null ? Campus : Site
                    : requestedKind;
                if (string.Equals(kind.Trim(), Campus, StringComparison.OrdinalIgnoreCase) && siteId is not null)
                {
                    throw new ArgumentException("site must be blank when site_kind is CAMPUS.");
                }

                var offDutyUntil = row.ContainsKey("off_duty_until")
                    ? ParseCentralDateTime(Cell(row, "off_duty_until"))
                    : null;
                var value = NormalizePersonnel(new PersonnelInput(Cell(row, "name"), Cell(row, "email"), Cell(row, "phone"),
                    Cell(row, "status"), kind, siteId, offDutyUntil));
                var id = ImportTarget(Cell(row, "id"), value.Name, existing, seen);
                if (!row.ContainsKey("off_duty_until")
                    && id is { } existingId
                    && value.Status == "OFF_DUTY"
                    && existingById.TryGetValue(existingId, out var previous)
                    && previous.Status == "OFF_DUTY")
                {
                    // Older CSV exports did not carry this field; do not silently erase a saved expiry on re-import.
                    value = value with { OffDutyUntilUtc = previous.OffDutyUntilUtc };
                }
                return (Id: id, Value: value);
            },
            MaxImportRows);
        foreach (var (id, value) in rows)
        {
            _ = id is { } target
                ? await store.UpdatePersonnelAsync(target, value, actor, cancellationToken) ?? throw new KeyNotFoundException("Personnel record not found.")
                : await store.CreatePersonnelAsync(value, actor, cancellationToken);
        }
        return Counted(rows.Select(row => row.Id));
    }

    /// <summary>Fiber sites the user may see (administrators see all; others only their allowed site types).</summary>
    public async Task<IReadOnlyList<ResourceSiteEntry>> GetSitesAsync(AuthenticatedUser user, CancellationToken cancellationToken)
    {
        var sites = await store.GetFiberSitesAsync(cancellationToken);
        return user.IsAdministrator ? sites : sites.Where(site => user.Access.CanAccessSiteType(site.LocationType)).ToArray();
    }

    /// <summary>
    /// Sets the operator's status and optional comment for a visible fiber site (a site outside the user's scope is reported
    /// as not found). The site shows the more severe of this and its equipment's status; GOOD clears the operator's status.
    /// </summary>
    public async Task<ResourceSiteEntry> SetSiteStatusAsync(
        int siteId, string? status, string? note, AuthenticatedUser actor, CancellationToken cancellationToken)
    {
        var value = OneOf("status", status, ResourceRules.SiteStatuses);
        var comment = Optional("note", note, MaxSiteNoteLength);
        if ((await GetSitesAsync(actor, cancellationToken)).All(site => site.Id != siteId))
        {
            throw new KeyNotFoundException("Fiber site not found.");
        }
        return await store.SetSiteStatusAsync(siteId, value, comment, actor, cancellationToken)
            ?? throw new KeyNotFoundException("Fiber site not found.");
    }

    /// <summary>Board readiness for the sites this user may see, scored by <see cref="ResourceRules"/>.</summary>
    public async Task<ResourceReadiness> GetReadinessAsync(AuthenticatedUser user, CancellationToken cancellationToken) =>
        ResourceReadiness.Build(
            await store.GetEquipmentAsync(cancellationToken),
            await store.GetPersonnelAsync(cancellationToken),
            await GetSitesAsync(user, cancellationToken),
            await store.GetHomeBaseAsync(cancellationToken),
            await store.GetEquipmentCategoriesAsync(cancellationToken));

    public Task<IReadOnlyList<EquipmentCategoryEntry>> GetEquipmentCategoriesAsync(CancellationToken cancellationToken) =>
        store.GetEquipmentCategoriesAsync(cancellationToken);

    /// <summary>Adds an equipment type. Its key is the label in upper case with every run of other characters as "_" (at most 32).</summary>
    public Task<EquipmentCategoryEntry> CreateEquipmentCategoryAsync(string? label, AuthenticatedUser actor, CancellationToken cancellationToken)
    {
        var name = Required("label", label, 64);
        var key = CategoryKey(name);
        return store.CreateEquipmentCategoryAsync(key, name, actor, cancellationToken);
    }

    public async Task<EquipmentCategoryEntry> RenameEquipmentCategoryAsync(string key, string? label, AuthenticatedUser actor, CancellationToken cancellationToken) =>
        await store.RenameEquipmentCategoryAsync(key, Required("label", label, 64), actor, cancellationToken)
        ?? throw new KeyNotFoundException("Equipment type not found.");

    public async Task DeleteEquipmentCategoryAsync(string key, AuthenticatedUser actor, CancellationToken cancellationToken)
    {
        if (!await store.DeleteEquipmentCategoryAsync(key, actor, cancellationToken))
        {
            throw new KeyNotFoundException("Equipment type not found.");
        }
    }

    public static string CategoryKey(string label)
    {
        var key = System.Text.RegularExpressions.Regex.Replace(label.ToUpperInvariant(), "[^A-Z0-9]+", "_").Trim('_');
        key = key.Length > 32 ? key[..32].TrimEnd('_') : key;
        return key.Length > 0 ? key : throw new ArgumentException("label must contain a letter or digit.");
    }

    public Task<HomeBase> GetHomeBaseAsync(CancellationToken cancellationToken) => store.GetHomeBaseAsync(cancellationToken);

    /// <summary>Sets the home base to a monitored site, or back to LR Campus with <c>null</c>.</summary>
    public Task<HomeBase> SetHomeBaseAsync(int? siteId, AuthenticatedUser actor, CancellationToken cancellationToken)
    {
        if (siteId is <= 0)
        {
            throw new ArgumentException("site_id must be a positive site ID or null.");
        }
        return store.SetHomeBaseAsync(siteId, actor, cancellationToken);
    }

    /// <summary>Validates equipment input. Fields that do not belong to the chosen location kind are dropped.</summary>
    public static EquipmentValue NormalizeEquipment(EquipmentInput input)
    {
        var name = Required("name", input.Name, 128);
        // The type must exist in equipment_categories; the store checks that inside the write.
        var category = Required("category", input.Category, 32).ToUpperInvariant();
        var status = OneOf("status", input.Status, ResourceRules.EquipmentStatuses);
        // Ready equipment needs no explanation; every other status says why (the column is NOT NULL, so blank is "").
        var description = status == "READY" && string.IsNullOrWhiteSpace(input.StatusDescription)
            ? ""
            : Required("status_description", input.StatusDescription, MaxDescriptionLength);
        var kind = string.IsNullOrWhiteSpace(input.LocationKind)
            ? Campus
            : OneOf("location_kind", input.LocationKind, EquipmentLocationKinds);

        int? siteId = kind == Site ? PositiveId("site_id", input.SiteId, "a SITE location") : null;
        int? techId = kind == Tech ? PositiveId("tech_id", input.TechId, "a TECH location") : null;
        var custodian = kind == Offsite ? Required("offsite_custodian", input.OffsiteCustodian, 255) : null;
        var permanent = input.IsPermanent == true;

        if (permanent && kind != Site)
        {
            throw new ArgumentException("Permanently installed equipment must be at a SITE.");
        }
        if (!ResourceRules.StatusAllowed(status, kind, permanent))
        {
            var kinds = ResourceRules.StatusLocations[status];
            var install = ResourceRules.InstallStatuses.Contains(status) && !kinds.Contains(Site) ? ", or permanently installed at its SITE" : "";
            throw new ArgumentException($"{status} equipment must be at {string.Join(" or ", kinds)}{install}.");
        }
        return new EquipmentValue(name, category, status, description, kind, siteId, techId, custodian, permanent);
    }

    /// <summary>Validates personnel input. <c>site_id</c> is dropped unless the site kind is SITE.</summary>
    public static PersonnelValue NormalizePersonnel(PersonnelInput input)
    {
        var name = Required("name", input.Name, 128);
        var email = SiteContactRules.NormalizeOptional("email", input.Email);
        var phone = SiteContactRules.NormalizeOptional("phone", input.Phone);
        if (email is null && phone is null)
        {
            throw new ArgumentException("email or phone is required.");
        }
        var status = OneOf("status", input.Status, ResourceRules.PersonnelStatuses);
        var kind = string.IsNullOrWhiteSpace(input.SiteKind)
            ? Campus
            : OneOf("site_kind", input.SiteKind, PersonnelSiteKinds);
        int? siteId = kind == Site ? PositiveId("site_id", input.SiteId, "a SITE location") : null;
        var offDutyUntilUtc = NormalizeOffDutyUntil(status, input.OffDutyUntil);
        return new PersonnelValue(name, email, phone, status, kind, siteId, offDutyUntilUtc);
    }

    private static DateTime? NormalizeOffDutyUntil(string status, DateTime? centralLocal)
    {
        if (centralLocal is null) return null;
        if (status != "OFF_DUTY")
        {
            throw new ArgumentException("off_duty_until is only allowed when status is OFF_DUTY.");
        }

        var local = centralLocal.Value;
        if (local.Kind != DateTimeKind.Unspecified)
        {
            throw new ArgumentException("off_duty_until must be a Central local date and time without a timezone offset.");
        }
        if (local.Ticks % TimeSpan.TicksPerMinute != 0)
        {
            throw new ArgumentException("off_duty_until must have minute precision.");
        }

        var central = SchedulerScheduleClock.CentralTimeZone;
        if (central.IsInvalidTime(local))
        {
            throw new ArgumentException("off_duty_until is not a valid America/Chicago time because of the daylight-saving transition.");
        }
        // Match SchedulerScheduleClock: an overlapping fall-back wall time uses its first (daylight) occurrence.
        var offset = central.IsAmbiguousTime(local)
            ? central.GetAmbiguousTimeOffsets(local).Max()
            : central.GetUtcOffset(local);
        var utc = new DateTimeOffset(local, offset).UtcDateTime;
        if (utc <= DateTime.UtcNow)
        {
            throw new ArgumentException("off_duty_until must be in the future.");
        }
        return utc;
    }

    private static DateTime? ParseCentralDateTime(string? value)
    {
        if (string.IsNullOrWhiteSpace(value)) return null;
        var formats = new[]
        {
            "yyyy-MM-dd'T'HH:mm",
            "yyyy-MM-dd'T'HH:mm:ss",
            "yyyy-MM-dd'T'HH:mm:ss.FFFFFFF",
        };
        if (!DateTime.TryParseExact(value.Trim(), formats, CultureInfo.InvariantCulture, DateTimeStyles.None, out var parsed))
        {
            throw new ArgumentException("off_duty_until must use an ISO date/time in America/Chicago.");
        }
        return DateTime.SpecifyKind(parsed, DateTimeKind.Unspecified);
    }

    private static Dictionary<string, string> CsvColumns(IReadOnlyList<string> columns) =>
        columns.ToDictionary(column => column, column => column, StringComparer.Ordinal);

    /// <summary>A cell's text, without the apostrophe the Admin export puts before a leading =, +, -, or @ (such as "+1 501…").</summary>
    private static string? Cell(IReadOnlyDictionary<string, string?> row, string column) =>
        row.TryGetValue(column, out var value) && value is { Length: > 1 } && value[0] == '\'' && "=+-@".Contains(value[1]) ? value[1..]
        : value;

    /// <summary>A blank or CAMPUS site is the home base (null); anything else must name a monitored site.</summary>
    private static int? SiteId(string? name, IReadOnlyDictionary<string, int> sites)
    {
        var trimmed = name?.Trim();
        if (string.IsNullOrEmpty(trimmed) || trimmed.Equals(Campus, StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }
        return sites.TryGetValue(trimmed, out var id) ? id : throw new ArgumentException($"Site '{trimmed}' does not exist.");
    }

    private static int? UniqueId(string noun, string name, IReadOnlyList<(int Id, string Name)> records)
    {
        var matches = records.Where(record => record.Name.Equals(name, StringComparison.OrdinalIgnoreCase)).Take(2).ToArray();
        return matches.Length switch
        {
            0 => null,
            1 => matches[0].Id,
            _ => throw new ArgumentException($"More than one {noun} is named '{name}'; use the id column or rename one."),
        };
    }

    /// <summary>The record a CSV row updates (null adds one): its <c>id</c>, else a unique name match. Each record may appear once per file.</summary>
    private static int? ImportTarget(string? idText, string name, IReadOnlyList<(int Id, string Name)> existing, HashSet<string> seen)
    {
        int? id;
        if (string.IsNullOrWhiteSpace(idText))
        {
            id = UniqueId("record", name, existing);
        }
        else if (int.TryParse(idText.Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out var parsed) && existing.Any(record => record.Id == parsed))
        {
            id = parsed;
        }
        else
        {
            throw new ArgumentException($"id {idText.Trim()} does not match an existing record; leave it blank to add one.");
        }
        if (!seen.Add(id?.ToString(CultureInfo.InvariantCulture) ?? $"new:{name}"))
        {
            throw new ArgumentException($"'{name}' appears more than once in the file.");
        }
        return id;
    }

    private static bool? Flag(string? value) => value?.Trim().ToLowerInvariant() switch
    {
        null or "" => null,
        "true" or "yes" or "y" or "1" => true,
        "false" or "no" or "n" or "0" => false,
        _ => throw new ArgumentException("is_permanent must be true or false."),
    };

    private static ResourceImportResult Counted(IEnumerable<int?> targets)
    {
        var list = targets.ToArray();
        var updated = list.Count(id => id is not null);
        return new ResourceImportResult(list.Length, list.Length - updated, updated);
    }

    private static string Required(string field, string? value, int maxLength)
    {
        var trimmed = value?.Trim();
        if (string.IsNullOrEmpty(trimmed))
        {
            throw new ArgumentException($"{field} is required.");
        }
        if (trimmed.Length > maxLength)
        {
            throw new ArgumentException($"{field} must be at most {maxLength} characters.");
        }
        return trimmed;
    }

    private static string? Optional(string field, string? value, int maxLength) =>
        string.IsNullOrWhiteSpace(value) ? null : Required(field, value, maxLength);

    private static string OneOf(string field, string? value, IReadOnlyList<string> allowed)
    {
        var normalized = value?.Trim().ToUpperInvariant();
        return normalized is not null && allowed.Contains(normalized, StringComparer.Ordinal)
            ? normalized
            : throw new ArgumentException($"{field} must be one of: {string.Join(", ", allowed)}.");
    }

    private static int PositiveId(string field, int? value, string context) =>
        value is > 0 ? value.Value : throw new ArgumentException($"{field} is required for {context}.");
}
