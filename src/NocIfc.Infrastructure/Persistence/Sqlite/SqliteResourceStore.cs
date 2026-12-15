using System.Globalization;
using System.Text.Json;
using Microsoft.Data.Sqlite;
using NocIfc.Application.Abstractions.Resources;
using NocIfc.Domain.Identity;
using NocIfc.Domain.Resources;

namespace NocIfc.Infrastructure.Persistence.Sqlite;

/// <summary>
/// Raw-SQLite store for Resource Management. Equipment held by a tech stores only <c>tech_id</c>;
/// the tech's current site is joined in on every read. Each write and its audit event commit together.
/// When a tech or site is deleted, whatever pointed at it returns to the home base (CAMPUS).
/// </summary>
public sealed class SqliteResourceStore(SqliteConnectionFactory connections) : IResourceStore
{
    private const string EquipmentSelect = """
        SELECT e.id, e.name, e.category, e.status, e.status_description, e.location_kind,
               e.site_id, s.name, e.tech_id, p.name, p.site_kind, p.site_id, ps.name,
               e.offsite_custodian, e.created_at, e.updated_at, e.updated_by, e.is_permanent
        FROM equipment AS e
        LEFT JOIN monitored_locations AS s ON s.id = e.site_id
        LEFT JOIN personnel AS p ON p.id = e.tech_id
        LEFT JOIN monitored_locations AS ps ON ps.id = p.site_id
        """;

    private const string PersonnelSelect = """
        SELECT p.id, p.name, p.email, p.phone, p.status, p.site_kind, p.site_id, s.name,
               p.created_at, p.updated_at, p.updated_by
        FROM personnel AS p
        LEFT JOIN monitored_locations AS s ON s.id = p.site_id
        """;

    private static readonly JsonSerializerOptions AuditJson = new() { PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower };

    public async Task<IReadOnlyList<EquipmentEntry>> GetEquipmentAsync(CancellationToken cancellationToken)
    {
        await using var connection = await OpenAsync(cancellationToken);
        return await ReadEquipmentAsync(connection, null, null, null, cancellationToken);
    }

    public async Task<EquipmentEntry> CreateEquipmentAsync(
        EquipmentValue value, AuthenticatedUser actor, CancellationToken cancellationToken)
    {
        await using var connection = await OpenAsync(cancellationToken);
        using var transaction = connection.BeginTransaction();
        await EnsureEquipmentTargetsExistAsync(connection, transaction, value, cancellationToken);
        var now = FormatDate(DateTime.UtcNow);
        await using (var insert = connection.CreateCommand())
        {
            insert.Transaction = transaction;
            insert.CommandText = """
                INSERT INTO equipment (name, category, status, status_description, location_kind,
                    site_id, tech_id, offsite_custodian, is_permanent, created_at, updated_at, updated_by)
                VALUES ($name, $category, $status, $description, $kind,
                    $site_id, $tech_id, $custodian, $permanent, $now, $now, $updated_by)
                """;
            AddEquipmentParameters(insert, value, now, actor.Username);
            await insert.ExecuteNonQueryAsync(cancellationToken);
        }
        var id = await LastInsertIdAsync(connection, transaction, cancellationToken);
        var created = await ReadEquipmentByIdAsync(connection, transaction, id, cancellationToken) ?? throw new InvalidOperationException();
        await AuditAsync(connection, transaction, actor, "resource_equipment_created", "equipment", id, null, created, null, cancellationToken);
        await RefreshSiteStatusesAsync(connection, transaction, [ResourceSiteStatusRules.EquipmentSiteId(created)], actor, cancellationToken);
        transaction.Commit();
        return created;
    }

    public async Task<EquipmentEntry?> UpdateEquipmentAsync(
        int id, EquipmentValue value, AuthenticatedUser actor, CancellationToken cancellationToken)
    {
        await using var connection = await OpenAsync(cancellationToken);
        using var transaction = connection.BeginTransaction();
        var before = await ReadEquipmentByIdAsync(connection, transaction, id, cancellationToken);
        if (before is null)
        {
            return null;
        }
        await EnsureEquipmentTargetsExistAsync(connection, transaction, value, cancellationToken);
        await using (var update = connection.CreateCommand())
        {
            update.Transaction = transaction;
            update.CommandText = """
                UPDATE equipment
                SET name = $name, category = $category, status = $status, status_description = $description,
                    location_kind = $kind, site_id = $site_id, tech_id = $tech_id,
                    offsite_custodian = $custodian, is_permanent = $permanent,
                    updated_at = $now, updated_by = $updated_by
                WHERE id = $id
                """;
            AddEquipmentParameters(update, value, FormatDate(DateTime.UtcNow), actor.Username);
            update.Parameters.AddWithValue("$id", id);
            await update.ExecuteNonQueryAsync(cancellationToken);
        }
        var after = await ReadEquipmentByIdAsync(connection, transaction, id, cancellationToken) ?? throw new InvalidOperationException();
        await AuditAsync(connection, transaction, actor, "resource_equipment_updated", "equipment", id, before, after, null, cancellationToken);
        if (before.Status != after.Status || before.LocationKind != after.LocationKind || before.SiteId != after.SiteId
            || before.TechId != after.TechId || before.TechSiteKind != after.TechSiteKind || before.TechSiteId != after.TechSiteId
            || before.IsPermanent != after.IsPermanent)
        {
            await RefreshSiteStatusesAsync(connection, transaction,
                [ResourceSiteStatusRules.EquipmentSiteId(before), ResourceSiteStatusRules.EquipmentSiteId(after)], actor, cancellationToken);
        }
        transaction.Commit();
        return after;
    }

    public async Task<bool> DeleteEquipmentAsync(int id, AuthenticatedUser actor, CancellationToken cancellationToken)
    {
        await using var connection = await OpenAsync(cancellationToken);
        using var transaction = connection.BeginTransaction();
        var before = await ReadEquipmentByIdAsync(connection, transaction, id, cancellationToken);
        if (before is null)
        {
            return false;
        }
        await ExecuteByIdAsync(connection, transaction, "DELETE FROM equipment WHERE id = $id", id, cancellationToken);
        await AuditAsync(connection, transaction, actor, "resource_equipment_deleted", "equipment", id, before, null, null, cancellationToken);
        await RefreshSiteStatusesAsync(connection, transaction, [ResourceSiteStatusRules.EquipmentSiteId(before)], actor, cancellationToken);
        transaction.Commit();
        return true;
    }

    public async Task<IReadOnlyList<PersonnelEntry>> GetPersonnelAsync(CancellationToken cancellationToken)
    {
        await using var connection = await OpenAsync(cancellationToken);
        return await ReadPersonnelAsync(connection, null, null, null, cancellationToken);
    }

    public async Task<PersonnelEntry> CreatePersonnelAsync(
        PersonnelValue value, AuthenticatedUser actor, CancellationToken cancellationToken)
    {
        await using var connection = await OpenAsync(cancellationToken);
        using var transaction = connection.BeginTransaction();
        await EnsureSiteExistsAsync(connection, transaction, value.SiteId, cancellationToken);
        var now = FormatDate(DateTime.UtcNow);
        await using (var insert = connection.CreateCommand())
        {
            insert.Transaction = transaction;
            insert.CommandText = """
                INSERT INTO personnel (name, email, phone, status, site_kind, site_id, created_at, updated_at, updated_by)
                VALUES ($name, $email, $phone, $status, $kind, $site_id, $now, $now, $updated_by)
                """;
            AddPersonnelParameters(insert, value, now, actor.Username);
            await insert.ExecuteNonQueryAsync(cancellationToken);
        }
        var id = await LastInsertIdAsync(connection, transaction, cancellationToken);
        var created = await ReadPersonnelByIdAsync(connection, transaction, id, cancellationToken) ?? throw new InvalidOperationException();
        await AuditAsync(connection, transaction, actor, "resource_personnel_created", "personnel", id, null, created, null, cancellationToken);
        transaction.Commit();
        return created;
    }

    public async Task<PersonnelEntry?> UpdatePersonnelAsync(
        int id, PersonnelValue value, AuthenticatedUser actor, CancellationToken cancellationToken)
    {
        await using var connection = await OpenAsync(cancellationToken);
        using var transaction = connection.BeginTransaction();
        var before = await ReadPersonnelByIdAsync(connection, transaction, id, cancellationToken);
        if (before is null)
        {
            return null;
        }
        var siteChanged = before.SiteKind != value.SiteKind || before.SiteId != value.SiteId;
        IReadOnlyList<EquipmentEntry> held = Array.Empty<EquipmentEntry>();
        if (siteChanged)
        {
            held = await ReadEquipmentAsync(connection, transaction, "e.tech_id = $tech_id",
                command => command.Parameters.AddWithValue("$tech_id", id), cancellationToken);
        }
        await EnsureSiteExistsAsync(connection, transaction, value.SiteId, cancellationToken);
        await using (var update = connection.CreateCommand())
        {
            update.Transaction = transaction;
            update.CommandText = """
                UPDATE personnel
                SET name = $name, email = $email, phone = $phone, status = $status, site_kind = $kind,
                    site_id = $site_id, updated_at = $now, updated_by = $updated_by
                WHERE id = $id
                """;
            AddPersonnelParameters(update, value, FormatDate(DateTime.UtcNow), actor.Username);
            update.Parameters.AddWithValue("$id", id);
            await update.ExecuteNonQueryAsync(cancellationToken);
        }
        var after = await ReadPersonnelByIdAsync(connection, transaction, id, cancellationToken) ?? throw new InvalidOperationException();
        await AuditAsync(connection, transaction, actor, "resource_personnel_updated", "personnel", id, before, after, null, cancellationToken);
        if (siteChanged && held.Count > 0)
        {
            await RefreshSiteStatusesAsync(connection, transaction,
                [ResourceSiteStatusRules.PersonnelSiteId(before), ResourceSiteStatusRules.PersonnelSiteId(after)], actor, cancellationToken);
        }
        transaction.Commit();
        return after;
    }

    public async Task<bool> DeletePersonnelAsync(int id, AuthenticatedUser actor, CancellationToken cancellationToken)
    {
        await using var connection = await OpenAsync(cancellationToken);
        using var transaction = connection.BeginTransaction();
        var before = await ReadPersonnelByIdAsync(connection, transaction, id, cancellationToken);
        if (before is null)
        {
            return false;
        }
        var held = await ReadEquipmentAsync(connection, transaction, "e.tech_id = $tech_id",
            command => command.Parameters.AddWithValue("$tech_id", id), cancellationToken);
        await ReturnEquipmentToHomeBaseAsync(connection, transaction, held, $"{before.Name} was deleted", actor, cancellationToken);
        await ExecuteByIdAsync(connection, transaction, "DELETE FROM personnel WHERE id = $id", id, cancellationToken);
        await AuditAsync(connection, transaction, actor, "resource_personnel_deleted", "personnel", id, before, null, null, cancellationToken);
        if (held.Count > 0)
        {
            await RefreshSiteStatusesAsync(connection, transaction, [ResourceSiteStatusRules.PersonnelSiteId(before)], actor, cancellationToken);
        }
        transaction.Commit();
        return true;
    }

    private const string SiteSelect = """
        SELECT l.id, l.name, l.lat, l.lon, l.loc_type, COALESCE(r.status, 'GOOD'), r.updated_at, r.updated_by
        FROM monitored_locations AS l
        LEFT JOIN resource_site_statuses AS r ON r.site_id = l.id
        WHERE l.name IS NOT NULL AND l.name <> '' AND lower(COALESCE(l.loc_type, '')) LIKE '%fiber%'
        """;

    public async Task<IReadOnlyList<ResourceSiteEntry>> GetFiberSitesAsync(CancellationToken cancellationToken)
    {
        await using var connection = await OpenAsync(cancellationToken);
        return await ReadSitesAsync(connection, null, null, cancellationToken);
    }

    public async Task<ResourceSiteEntry?> SetSiteStatusAsync(
        int siteId, string status, AuthenticatedUser actor, CancellationToken cancellationToken)
    {
        await using var connection = await OpenAsync(cancellationToken);
        using var transaction = connection.BeginTransaction();
        var before = (await ReadSitesAsync(connection, transaction, siteId, cancellationToken)).SingleOrDefault();
        if (before is null)
        {
            return null;
        }
        await using (var upsert = connection.CreateCommand())
        {
            upsert.Transaction = transaction;
            upsert.CommandText = """
                INSERT INTO resource_site_statuses (site_id, status, updated_at, updated_by)
                VALUES ($site_id, $status, $now, $updated_by)
                ON CONFLICT (site_id) DO UPDATE SET status = excluded.status, updated_at = excluded.updated_at, updated_by = excluded.updated_by
                """;
            upsert.Parameters.AddWithValue("$site_id", siteId);
            upsert.Parameters.AddWithValue("$status", status);
            upsert.Parameters.AddWithValue("$now", FormatDate(DateTime.UtcNow));
            upsert.Parameters.AddWithValue("$updated_by", actor.Username);
            await upsert.ExecuteNonQueryAsync(cancellationToken);
        }
        var after = (await ReadSitesAsync(connection, transaction, siteId, cancellationToken)).Single();
        await AuditAsync(connection, transaction, actor, "resource_site_status_updated", "site", siteId, before, after, null, cancellationToken);
        transaction.Commit();
        return after;
    }

    private static async Task<IReadOnlyList<ResourceSiteEntry>> ReadSitesAsync(
        SqliteConnection connection, SqliteTransaction? transaction, int? siteId, CancellationToken cancellationToken)
    {
        await using var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = SiteSelect + (siteId is null ? "" : " AND l.id = $id") + " ORDER BY l.name COLLATE NOCASE";
        if (siteId is { } id) command.Parameters.AddWithValue("$id", id);
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        var rows = new List<ResourceSiteEntry>();
        while (await reader.ReadAsync(cancellationToken))
        {
            rows.Add(new ResourceSiteEntry(
                reader.GetInt32(0), reader.GetString(1),
                reader.IsDBNull(2) ? null : reader.GetDouble(2), reader.IsDBNull(3) ? null : reader.GetDouble(3),
                ReadString(reader, 4), reader.GetString(5), reader.IsDBNull(6) ? null : ReadDateTime(reader, 6), ReadString(reader, 7)));
        }
        return rows;
    }

    public async Task<IReadOnlyDictionary<string, int>> GetSiteIdsByNameAsync(CancellationToken cancellationToken)
    {
        await using var connection = await OpenAsync(cancellationToken);
        await using var command = connection.CreateCommand();
        command.CommandText = "SELECT name, id FROM monitored_locations WHERE name IS NOT NULL";
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        var sites = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        while (await reader.ReadAsync(cancellationToken))
        {
            sites.TryAdd(reader.GetString(0), reader.GetInt32(1));
        }
        return sites;
    }

    public async Task<IReadOnlyList<EquipmentCategoryEntry>> GetEquipmentCategoriesAsync(CancellationToken cancellationToken)
    {
        await using var connection = await OpenAsync(cancellationToken);
        return await ReadCategoriesAsync(connection, null, null, cancellationToken);
    }

    public async Task<EquipmentCategoryEntry> CreateEquipmentCategoryAsync(
        string key, string label, AuthenticatedUser actor, CancellationToken cancellationToken)
    {
        await using var connection = await OpenAsync(cancellationToken);
        using var transaction = connection.BeginTransaction();
        var existing = await ReadCategoriesAsync(connection, transaction, null, cancellationToken);
        if (existing.Any(category => category.Key == key))
        {
            throw new ArgumentException($"An equipment type with key {key} already exists.");
        }
        EnsureLabelFree(existing, label, null);
        await using (var insert = connection.CreateCommand())
        {
            insert.Transaction = transaction;
            insert.CommandText = "INSERT INTO equipment_categories (key, label, sort_order) VALUES ($key, $label, $order)";
            insert.Parameters.AddWithValue("$key", key);
            insert.Parameters.AddWithValue("$label", label);
            insert.Parameters.AddWithValue("$order", existing.Count == 0 ? 0 : existing.Max(category => category.SortOrder) + 1);
            await insert.ExecuteNonQueryAsync(cancellationToken);
        }
        var created = (await ReadCategoriesAsync(connection, transaction, key, cancellationToken)).Single();
        await AuditAsync(connection, transaction, actor, "resource_equipment_category_created", "equipment_category", null, null, created, null, cancellationToken);
        transaction.Commit();
        return created;
    }

    public async Task<EquipmentCategoryEntry?> RenameEquipmentCategoryAsync(
        string key, string label, AuthenticatedUser actor, CancellationToken cancellationToken)
    {
        await using var connection = await OpenAsync(cancellationToken);
        using var transaction = connection.BeginTransaction();
        var existing = await ReadCategoriesAsync(connection, transaction, null, cancellationToken);
        var before = existing.FirstOrDefault(category => category.Key == key);
        if (before is null)
        {
            return null;
        }
        EnsureLabelFree(existing, label, key);
        await using (var update = connection.CreateCommand())
        {
            update.Transaction = transaction;
            update.CommandText = "UPDATE equipment_categories SET label = $label WHERE key = $key";
            update.Parameters.AddWithValue("$label", label);
            update.Parameters.AddWithValue("$key", key);
            await update.ExecuteNonQueryAsync(cancellationToken);
        }
        var after = (await ReadCategoriesAsync(connection, transaction, key, cancellationToken)).Single();
        await AuditAsync(connection, transaction, actor, "resource_equipment_category_updated", "equipment_category", null, before, after, null, cancellationToken);
        transaction.Commit();
        return after;
    }

    public async Task<bool> DeleteEquipmentCategoryAsync(string key, AuthenticatedUser actor, CancellationToken cancellationToken)
    {
        await using var connection = await OpenAsync(cancellationToken);
        using var transaction = connection.BeginTransaction();
        var before = (await ReadCategoriesAsync(connection, transaction, key, cancellationToken)).SingleOrDefault();
        if (before is null)
        {
            return false;
        }
        if (before.ItemCount > 0)
        {
            throw new ArgumentException($"{before.Label} is used by {before.ItemCount} equipment item(s); change their type first.");
        }
        await using (var delete = connection.CreateCommand())
        {
            delete.Transaction = transaction;
            delete.CommandText = "DELETE FROM equipment_categories WHERE key = $key";
            delete.Parameters.AddWithValue("$key", key);
            await delete.ExecuteNonQueryAsync(cancellationToken);
        }
        await AuditAsync(connection, transaction, actor, "resource_equipment_category_deleted", "equipment_category", null, before, null, null, cancellationToken);
        transaction.Commit();
        return true;
    }

    private static void EnsureLabelFree(IReadOnlyList<EquipmentCategoryEntry> existing, string label, string? exceptKey)
    {
        if (existing.Any(category => category.Key != exceptKey && category.Label.Equals(label, StringComparison.OrdinalIgnoreCase)))
        {
            throw new ArgumentException($"An equipment type named {label} already exists.");
        }
    }

    private static async Task<IReadOnlyList<EquipmentCategoryEntry>> ReadCategoriesAsync(
        SqliteConnection connection, SqliteTransaction? transaction, string? key, CancellationToken cancellationToken)
    {
        await using var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = """
            SELECT c.key, c.label, c.sort_order, (SELECT count(*) FROM equipment AS e WHERE e.category = c.key)
            FROM equipment_categories AS c
            """ + (key is null ? "" : " WHERE c.key = $key") + " ORDER BY c.sort_order, c.label COLLATE NOCASE";
        if (key is not null) command.Parameters.AddWithValue("$key", key);
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        var rows = new List<EquipmentCategoryEntry>();
        while (await reader.ReadAsync(cancellationToken))
        {
            rows.Add(new EquipmentCategoryEntry(reader.GetString(0), reader.GetString(1), reader.GetInt32(2), reader.GetInt32(3)));
        }
        return rows;
    }

    public async Task<ReadinessBrief> GetReadinessBriefAsync(CancellationToken cancellationToken)
    {
        await using var connection = await OpenAsync(cancellationToken);
        await using var command = connection.CreateCommand();
        command.CommandText = "SELECT readiness_brief, readiness_brief_time FROM system_config ORDER BY id LIMIT 1";
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        return await reader.ReadAsync(cancellationToken)
            ? new ReadinessBrief(ReadString(reader, 0), reader.IsDBNull(1) ? null : ReadDateTime(reader, 1))
            : new ReadinessBrief(null, null);
    }

    public async Task SaveReadinessBriefAsync(string content, DateTime generatedAtUtc, CancellationToken cancellationToken)
    {
        await using var connection = await OpenAsync(cancellationToken);
        await using var command = connection.CreateCommand();
        command.CommandText = "UPDATE system_config SET readiness_brief = $brief, readiness_brief_time = $at WHERE id = (SELECT id FROM system_config ORDER BY id LIMIT 1)";
        command.Parameters.AddWithValue("$brief", content);
        command.Parameters.AddWithValue("$at", FormatDate(generatedAtUtc));
        if (await command.ExecuteNonQueryAsync(cancellationToken) == 0)
        {
            throw new InvalidOperationException("system_config has no row; run the migrate service to seed it.");
        }
    }

    public async Task<HomeBase> GetHomeBaseAsync(CancellationToken cancellationToken)
    {
        await using var connection = await OpenAsync(cancellationToken);
        return await ReadHomeBaseAsync(connection, null, cancellationToken);
    }

    public async Task<HomeBase> SetHomeBaseAsync(int? siteId, AuthenticatedUser actor, CancellationToken cancellationToken)
    {
        await using var connection = await OpenAsync(cancellationToken);
        using var transaction = connection.BeginTransaction();
        await EnsureSiteExistsAsync(connection, transaction, siteId, cancellationToken);
        var before = await ReadHomeBaseAsync(connection, transaction, cancellationToken);
        await WriteHomeBaseAsync(connection, transaction, siteId, cancellationToken);
        var after = await ReadHomeBaseAsync(connection, transaction, cancellationToken);
        await AuditAsync(connection, transaction, actor, "resource_home_base_updated", "home_base", null, before, after, null, cancellationToken);
        transaction.Commit();
        return after;
    }

    /// <summary>
    /// Called inside a site-deleting transaction (site import, Danger Zone). Personnel at the site and
    /// equipment located at it return to the home base, and the home base setting is cleared if it is
    /// that site. Equipment held by those techs follows them automatically.
    /// </summary>
    internal static async Task ReturnSiteReferencesToHomeBaseAsync(
        SqliteConnection connection,
        SqliteTransaction transaction,
        int siteId,
        string reason,
        AuthenticatedUser actor,
        CancellationToken cancellationToken)
    {
        var homeBase = await ReadHomeBaseAsync(connection, transaction, cancellationToken);
        if (homeBase.SiteId == siteId)
        {
            await WriteHomeBaseAsync(connection, transaction, null, cancellationToken);
            await AuditAsync(connection, transaction, actor, "resource_home_base_updated", "home_base", null,
                homeBase, new HomeBase(null, null), reason, cancellationToken);
        }

        var techs = await ReadPersonnelAsync(connection, transaction, "p.site_id = $site_id",
            command => command.Parameters.AddWithValue("$site_id", siteId), cancellationToken);
        foreach (var tech in techs)
        {
            await using (var update = connection.CreateCommand())
            {
                update.Transaction = transaction;
                update.CommandText = """
                    UPDATE personnel SET site_kind = 'CAMPUS', site_id = NULL, updated_at = $now, updated_by = $updated_by
                    WHERE id = $id
                    """;
                update.Parameters.AddWithValue("$now", FormatDate(DateTime.UtcNow));
                update.Parameters.AddWithValue("$updated_by", actor.Username);
                update.Parameters.AddWithValue("$id", tech.Id);
                await update.ExecuteNonQueryAsync(cancellationToken);
            }
            var after = await ReadPersonnelByIdAsync(connection, transaction, tech.Id, cancellationToken);
            await AuditAsync(connection, transaction, actor, "resource_personnel_returned", "personnel", tech.Id, tech, after, reason, cancellationToken);
        }

        var equipment = await ReadEquipmentAsync(connection, transaction, "e.site_id = $site_id",
            command => command.Parameters.AddWithValue("$site_id", siteId), cancellationToken);
        await ReturnEquipmentToHomeBaseAsync(connection, transaction, equipment, reason, actor, cancellationToken);
    }

    /// <summary>
    /// Moves equipment to CAMPUS and clears its site, tech, custodian, and permanent flag. DEPLOYED
    /// equipment cannot be deployed at the home base, so it goes into MAINTENANCE with an explanatory
    /// status description; other statuses and descriptions are kept.
    /// </summary>
    private static async Task ReturnEquipmentToHomeBaseAsync(
        SqliteConnection connection,
        SqliteTransaction transaction,
        IReadOnlyList<EquipmentEntry> items,
        string reason,
        AuthenticatedUser actor,
        CancellationToken cancellationToken)
    {
        foreach (var item in items)
        {
            var deployed = item.Status == "DEPLOYED";
            await using (var update = connection.CreateCommand())
            {
                update.Transaction = transaction;
                update.CommandText = """
                    UPDATE equipment
                    SET location_kind = 'CAMPUS', site_id = NULL, tech_id = NULL, offsite_custodian = NULL,
                        is_permanent = 0, status = $status, status_description = $description,
                        updated_at = $now, updated_by = $updated_by
                    WHERE id = $id
                    """;
                update.Parameters.AddWithValue("$status", deployed ? "MAINTENANCE" : item.Status);
                update.Parameters.AddWithValue("$description", deployed
                    ? $"Returned to home base automatically because {reason}. Check it before redeploying."
                    : item.StatusDescription);
                update.Parameters.AddWithValue("$now", FormatDate(DateTime.UtcNow));
                update.Parameters.AddWithValue("$updated_by", actor.Username);
                update.Parameters.AddWithValue("$id", item.Id);
                await update.ExecuteNonQueryAsync(cancellationToken);
            }
            var after = await ReadEquipmentByIdAsync(connection, transaction, item.Id, cancellationToken);
            await AuditAsync(connection, transaction, actor, "resource_equipment_returned", "equipment", item.Id, item, after, reason, cancellationToken);
        }
    }

    private static async Task RefreshSiteStatusesAsync(
        SqliteConnection connection, SqliteTransaction transaction, IEnumerable<int?> siteIds,
        AuthenticatedUser actor, CancellationToken cancellationToken)
    {
        var ids = siteIds.Where(siteId => siteId is not null).Select(siteId => siteId!.Value).Distinct().ToArray();
        if (ids.Length == 0) return;

        var equipment = await ReadEquipmentAsync(connection, transaction, null, null, cancellationToken);
        foreach (var siteId in ids)
        {
            var before = (await ReadSitesAsync(connection, transaction, siteId, cancellationToken)).SingleOrDefault();
            if (before is null) continue;
            var status = ResourceSiteStatusRules.Derive(siteId, equipment);
            if (before.UpdatedBy is null && before.UpdatedAt is null && status == "GOOD") continue;
            if (before.UpdatedBy is null && before.UpdatedAt is not null && before.Status == status) continue;

            await using (var update = connection.CreateCommand())
            {
                update.Transaction = transaction;
                update.CommandText = """
                    INSERT INTO resource_site_statuses (site_id, status, updated_at, updated_by)
                    VALUES ($site_id, $status, $now, NULL)
                    ON CONFLICT (site_id) DO UPDATE SET
                        status = excluded.status, updated_at = excluded.updated_at, updated_by = NULL
                    """;
                update.Parameters.AddWithValue("$site_id", siteId);
                update.Parameters.AddWithValue("$status", status);
                update.Parameters.AddWithValue("$now", FormatDate(DateTime.UtcNow));
                await update.ExecuteNonQueryAsync(cancellationToken);
            }
            var after = (await ReadSitesAsync(connection, transaction, siteId, cancellationToken)).Single();
            await AuditAsync(connection, transaction, actor, "resource_site_status_updated", "site", siteId, before, after,
                "Recomputed after an equipment or carried-equipment location change", cancellationToken);
        }
    }

    private async Task<SqliteConnection> OpenAsync(CancellationToken cancellationToken)
    {
        var connection = connections.Create();
        await connection.OpenAsync(cancellationToken);
        return connection;
    }

    private static async Task<HomeBase> ReadHomeBaseAsync(
        SqliteConnection connection, SqliteTransaction? transaction, CancellationToken cancellationToken)
    {
        await using var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = """
            SELECT c.resource_home_base_site_id, l.name
            FROM system_config AS c
            LEFT JOIN monitored_locations AS l ON l.id = c.resource_home_base_site_id
            ORDER BY c.id LIMIT 1
            """;
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        // A dangling ID (site removed outside these paths) reads as the default home base.
        return await reader.ReadAsync(cancellationToken) && !reader.IsDBNull(1)
            ? new HomeBase(reader.GetInt32(0), reader.GetString(1))
            : new HomeBase(null, null);
    }

    private static async Task WriteHomeBaseAsync(
        SqliteConnection connection, SqliteTransaction transaction, int? siteId, CancellationToken cancellationToken)
    {
        await using var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = "UPDATE system_config SET resource_home_base_site_id = $site_id";
        command.Parameters.AddWithValue("$site_id", (object?)siteId ?? DBNull.Value);
        if (await command.ExecuteNonQueryAsync(cancellationToken) == 0)
        {
            throw new InvalidOperationException("system_config has no row; run the migrate service to seed it.");
        }
    }

    private static async Task EnsureEquipmentTargetsExistAsync(
        SqliteConnection connection, SqliteTransaction transaction, EquipmentValue value, CancellationToken cancellationToken)
    {
        await EnsureSiteExistsAsync(connection, transaction, value.SiteId, cancellationToken);
        await using (var category = connection.CreateCommand())
        {
            category.Transaction = transaction;
            category.CommandText = "SELECT 1 FROM equipment_categories WHERE key = $key";
            category.Parameters.AddWithValue("$key", value.Category);
            if (await category.ExecuteScalarAsync(cancellationToken) is null)
            {
                throw new ArgumentException($"Equipment type {value.Category} does not exist.");
            }
        }
        if (value.TechId is { } techId && !await ExistsAsync(connection, transaction, "personnel", techId, cancellationToken))
        {
            throw new ArgumentException($"Tech {techId} does not exist.");
        }
    }

    private static async Task EnsureSiteExistsAsync(
        SqliteConnection connection, SqliteTransaction transaction, int? siteId, CancellationToken cancellationToken)
    {
        if (siteId is { } id && !await ExistsAsync(connection, transaction, "monitored_locations", id, cancellationToken))
        {
            throw new ArgumentException($"Site {id} does not exist.");
        }
    }

    private static async Task<bool> ExistsAsync(
        SqliteConnection connection, SqliteTransaction transaction, string table, int id, CancellationToken cancellationToken)
    {
        await using var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = $"SELECT 1 FROM {table} WHERE id = $id LIMIT 1";
        command.Parameters.AddWithValue("$id", id);
        return await command.ExecuteScalarAsync(cancellationToken) is not null;
    }

    private static async Task<int> LastInsertIdAsync(
        SqliteConnection connection, SqliteTransaction transaction, CancellationToken cancellationToken)
    {
        await using var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = "SELECT last_insert_rowid()";
        return Convert.ToInt32(await command.ExecuteScalarAsync(cancellationToken), CultureInfo.InvariantCulture);
    }

    private static async Task ExecuteByIdAsync(
        SqliteConnection connection, SqliteTransaction transaction, string sql, int id, CancellationToken cancellationToken)
    {
        await using var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = sql;
        command.Parameters.AddWithValue("$id", id);
        await command.ExecuteNonQueryAsync(cancellationToken);
    }

    private static void AddEquipmentParameters(SqliteCommand command, EquipmentValue value, string now, string username)
    {
        command.Parameters.AddWithValue("$name", value.Name);
        command.Parameters.AddWithValue("$category", value.Category);
        command.Parameters.AddWithValue("$status", value.Status);
        command.Parameters.AddWithValue("$description", value.StatusDescription);
        command.Parameters.AddWithValue("$kind", value.LocationKind);
        command.Parameters.AddWithValue("$site_id", (object?)value.SiteId ?? DBNull.Value);
        command.Parameters.AddWithValue("$tech_id", (object?)value.TechId ?? DBNull.Value);
        command.Parameters.AddWithValue("$custodian", (object?)value.OffsiteCustodian ?? DBNull.Value);
        command.Parameters.AddWithValue("$permanent", value.IsPermanent);
        command.Parameters.AddWithValue("$now", now);
        command.Parameters.AddWithValue("$updated_by", username);
    }

    private static void AddPersonnelParameters(SqliteCommand command, PersonnelValue value, string now, string username)
    {
        command.Parameters.AddWithValue("$name", value.Name);
        command.Parameters.AddWithValue("$email", (object?)value.Email ?? DBNull.Value);
        command.Parameters.AddWithValue("$phone", (object?)value.Phone ?? DBNull.Value);
        command.Parameters.AddWithValue("$status", value.Status);
        command.Parameters.AddWithValue("$kind", value.SiteKind);
        command.Parameters.AddWithValue("$site_id", (object?)value.SiteId ?? DBNull.Value);
        command.Parameters.AddWithValue("$now", now);
        command.Parameters.AddWithValue("$updated_by", username);
    }

    private static async Task AuditAsync<T>(
        SqliteConnection connection,
        SqliteTransaction transaction,
        AuthenticatedUser actor,
        string eventType,
        string resource,
        int? id,
        T? before,
        T? after,
        string? reason,
        CancellationToken cancellationToken)
        where T : class
    {
        await using var audit = connection.CreateCommand();
        audit.Transaction = transaction;
        audit.CommandText = """
            INSERT INTO account_audit_events (actor_user_id, subject_user_id, event_type, event_detail, created_at)
            VALUES ($actor_id, NULL, $event_type, $detail, $created_at)
            """;
        audit.Parameters.AddWithValue("$actor_id", actor.Id);
        audit.Parameters.AddWithValue("$event_type", eventType);
        audit.Parameters.AddWithValue("$detail", JsonSerializer.Serialize(new { resource, id, reason, before, after }, AuditJson));
        audit.Parameters.AddWithValue("$created_at", FormatDate(DateTime.UtcNow));
        await audit.ExecuteNonQueryAsync(cancellationToken);
    }

    private static async Task<EquipmentEntry?> ReadEquipmentByIdAsync(
        SqliteConnection connection, SqliteTransaction transaction, int id, CancellationToken cancellationToken) =>
        (await ReadEquipmentAsync(connection, transaction, "e.id = $id",
            command => command.Parameters.AddWithValue("$id", id), cancellationToken)).SingleOrDefault();

    private static async Task<PersonnelEntry?> ReadPersonnelByIdAsync(
        SqliteConnection connection, SqliteTransaction transaction, int id, CancellationToken cancellationToken) =>
        (await ReadPersonnelAsync(connection, transaction, "p.id = $id",
            command => command.Parameters.AddWithValue("$id", id), cancellationToken)).SingleOrDefault();

    private static async Task<IReadOnlyList<EquipmentEntry>> ReadEquipmentAsync(
        SqliteConnection connection, SqliteTransaction? transaction, string? where, Action<SqliteCommand>? bind,
        CancellationToken cancellationToken)
    {
        await using var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = EquipmentSelect + (where is null ? "" : $" WHERE {where}") + " ORDER BY e.name COLLATE NOCASE, e.id";
        bind?.Invoke(command);
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        var rows = new List<EquipmentEntry>();
        while (await reader.ReadAsync(cancellationToken))
        {
            rows.Add(new EquipmentEntry(
                reader.GetInt32(0), reader.GetString(1), reader.GetString(2), reader.GetString(3),
                reader.GetString(4), reader.GetString(5), ReadInt(reader, 6), ReadString(reader, 7),
                ReadInt(reader, 8), ReadString(reader, 9), ReadString(reader, 10), ReadInt(reader, 11),
                ReadString(reader, 12), ReadString(reader, 13), reader.GetBoolean(17), ReadDateTime(reader, 14),
                ReadDateTime(reader, 15), ReadString(reader, 16)));
        }
        return rows;
    }

    private static async Task<IReadOnlyList<PersonnelEntry>> ReadPersonnelAsync(
        SqliteConnection connection, SqliteTransaction? transaction, string? where, Action<SqliteCommand>? bind,
        CancellationToken cancellationToken)
    {
        await using var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = PersonnelSelect + (where is null ? "" : $" WHERE {where}") + " ORDER BY p.name COLLATE NOCASE, p.id";
        bind?.Invoke(command);
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        var rows = new List<PersonnelEntry>();
        while (await reader.ReadAsync(cancellationToken))
        {
            rows.Add(new PersonnelEntry(
                reader.GetInt32(0), reader.GetString(1), ReadString(reader, 2), ReadString(reader, 3),
                reader.GetString(4), reader.GetString(5), ReadInt(reader, 6), ReadString(reader, 7),
                ReadDateTime(reader, 8), ReadDateTime(reader, 9), ReadString(reader, 10)));
        }
        return rows;
    }

    private static string FormatDate(DateTime value) =>
        value.ToString("yyyy-MM-dd HH:mm:ss.ffffff", CultureInfo.InvariantCulture);

    private static string? ReadString(SqliteDataReader reader, int ordinal) =>
        reader.IsDBNull(ordinal) ? null : reader.GetString(ordinal);

    private static int? ReadInt(SqliteDataReader reader, int ordinal) =>
        reader.IsDBNull(ordinal) ? null : reader.GetInt32(ordinal);

    private static DateTime ReadDateTime(SqliteDataReader reader, int ordinal) =>
        DateTime.SpecifyKind(reader.GetDateTime(ordinal), DateTimeKind.Utc);
}
