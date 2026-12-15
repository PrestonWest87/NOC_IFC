using System.Globalization;
using Microsoft.Data.Sqlite;
using NocIfc.Application.Abstractions.Settings;
using NocIfc.Application.Features.Settings;
using NocIfc.Domain.Identity;
using NocIfc.Domain.Settings;

namespace NocIfc.Infrastructure.Persistence.Sqlite;

public sealed class SqliteFacilityDirectoryStore(SqliteConnectionFactory connections) : IFacilityDirectoryStore
{
    private const string LocationColumns = """
        id, name, lat, lon, loc_type, district, priority, current_spc_risk, last_updated,
        under_maintenance, maintenance_etr, maintenance_reason, last_auto_ticket,
        last_escalation_ticket, last_auto_dispatch, last_escalation_dispatch,
        status_modified_by, status_modified_at
        """;

    public Task<IReadOnlyList<MonitoredLocationEntry>> GetAdminLocationsAsync(CancellationToken cancellationToken) =>
        GetLocationsAsync(cancellationToken);

    public async Task<IReadOnlyList<MonitoredLocationEntry>> GetLocationsAsync(CancellationToken cancellationToken)
    {
        await using var connection = connections.Create();
        await connection.OpenAsync(cancellationToken);
        await using var command = connection.CreateCommand();
        command.CommandText = $"SELECT {LocationColumns} FROM monitored_locations ORDER BY id";
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        var locations = new List<MonitoredLocationEntry>();
        while (await reader.ReadAsync(cancellationToken))
        {
            locations.Add(ReadLocation(reader));
        }
        return locations;
    }

    public async Task<IReadOnlyList<MonitoredLocationContactEntry>?> GetSiteContactsAsync(
        int locationId,
        CancellationToken cancellationToken)
    {
        await using var connection = connections.Create();
        await connection.OpenAsync(cancellationToken);
        if (!await LocationExistsAsync(connection, null, locationId, cancellationToken))
        {
            return null;
        }
        return await ReadSiteContactsAsync(connection, null, locationId, cancellationToken);
    }

    public async Task<IReadOnlyList<MonitoredLocationContactEntry>?> ReplaceSiteContactsAsync(
        int locationId,
        IReadOnlyList<MonitoredLocationContactValue> contacts,
        CancellationToken cancellationToken)
    {
        await using var connection = connections.Create();
        await connection.OpenAsync(cancellationToken);
        using var transaction = connection.BeginTransaction();
        if (!await LocationExistsAsync(connection, transaction, locationId, cancellationToken))
        {
            return null;
        }

        await using (var delete = connection.CreateCommand())
        {
            delete.Transaction = transaction;
            delete.CommandText = "DELETE FROM monitored_location_contacts WHERE monitored_location_id = $location_id";
            delete.Parameters.AddWithValue("$location_id", locationId);
            await delete.ExecuteNonQueryAsync(cancellationToken);
        }
        for (var index = 0; index < contacts.Count; index++)
        {
            var contact = contacts[index];
            await using var insert = connection.CreateCommand();
            insert.Transaction = transaction;
            insert.CommandText = """
                INSERT INTO monitored_location_contacts
                    (monitored_location_id, name, phone, email, sort_order)
                VALUES ($location_id, $name, $phone, $email, $sort_order)
                """;
            insert.Parameters.AddWithValue("$location_id", locationId);
            insert.Parameters.AddWithValue("$name", (object?)contact.Name ?? DBNull.Value);
            insert.Parameters.AddWithValue("$phone", (object?)contact.Phone ?? DBNull.Value);
            insert.Parameters.AddWithValue("$email", (object?)contact.Email ?? DBNull.Value);
            insert.Parameters.AddWithValue("$sort_order", index);
            await insert.ExecuteNonQueryAsync(cancellationToken);
        }
        transaction.Commit();
        return await ReadSiteContactsAsync(connection, null, locationId, cancellationToken);
    }

    /// <summary>
    /// Imports sites by name. "add" inserts new names only; "upsert" also updates matching names;
    /// "replace" upserts and then deletes only the sites whose names are missing from the file, so
    /// surviving sites keep their IDs (and their contacts, equipment, and personnel links). Equipment
    /// and personnel at a removed site return to the Resource Management home base, and a removed
    /// home-base site clears that setting; each move is audited under <paramref name="actor"/>.
    /// </summary>
    public async Task<int> ImportLocationsAsync(
        IReadOnlyList<MonitoredLocationImportRow> locations,
        string mode,
        AuthenticatedUser actor,
        CancellationToken cancellationToken)
    {
        await using var connection = connections.Create();
        await connection.OpenAsync(cancellationToken);
        using var transaction = connection.BeginTransaction();
        var existingNames = new HashSet<string>(StringComparer.Ordinal);
        await using (var existing = connection.CreateCommand())
        {
            existing.Transaction = transaction;
            existing.CommandText = "SELECT name FROM monitored_locations";
            await using var reader = await existing.ExecuteReaderAsync(cancellationToken);
            while (await reader.ReadAsync(cancellationToken))
            {
                if (!reader.IsDBNull(0))
                {
                    existingNames.Add(reader.GetString(0));
                }
            }
        }

        var validRows = locations
            .Where(location => !string.IsNullOrEmpty(location.Name) && location.Latitude is not null && location.Longitude is not null)
            .ToArray();
        if (mode == "replace")
        {
            var keep = validRows.Select(location => location.Name!).ToHashSet(StringComparer.Ordinal);
            var removed = existingNames.Where(name => !keep.Contains(name)).ToArray();
            await DeleteSitesAsync(connection, transaction, removed, actor, cancellationToken);
            existingNames.ExceptWith(removed);
        }

        var count = 0;
        foreach (var location in validRows)
        {
            var locationType = !string.IsNullOrEmpty(location.Type)
                ? location.Type
                : !string.IsNullOrEmpty(location.LocationType) ? location.LocationType : "General";
            var district = location.District ?? "Central";
            var priority = location.Priority ?? "P3-Moderate";
            if (mode is "upsert" or "replace" && existingNames.Contains(location.Name!))
            {
                await UpdateByNameAsync(
                    connection, transaction, location.Name!, location.Latitude!.Value,
                    location.Longitude!.Value, locationType, district, priority, cancellationToken);
                count++;
            }
            else if (!existingNames.Contains(location.Name!))
            {
                await InsertLocationAsync(
                    connection, transaction, location.Name!, location.Latitude!.Value,
                    location.Longitude!.Value, locationType, district, priority, cancellationToken);
                existingNames.Add(location.Name!);
                count++;
            }
        }
        transaction.Commit();
        return count;
    }

    private static async Task DeleteSitesAsync(
        SqliteConnection connection,
        SqliteTransaction transaction,
        IReadOnlyCollection<string> names,
        AuthenticatedUser actor,
        CancellationToken cancellationToken)
    {
        foreach (var name in names)
        {
            int id;
            await using (var lookup = connection.CreateCommand())
            {
                lookup.Transaction = transaction;
                lookup.CommandText = "SELECT id FROM monitored_locations WHERE name = $name";
                lookup.Parameters.AddWithValue("$name", name);
                id = Convert.ToInt32(await lookup.ExecuteScalarAsync(cancellationToken), CultureInfo.InvariantCulture);
            }
            await DeleteSiteAsync(connection, transaction, id, "was removed by a site import", actor, cancellationToken);
        }
    }

    /// <summary>Returns the site's equipment and personnel to home base (audited), then deletes its contacts, status, and row.</summary>
    private static async Task DeleteSiteAsync(
        SqliteConnection connection,
        SqliteTransaction transaction,
        int id,
        string reason,
        AuthenticatedUser actor,
        CancellationToken cancellationToken)
    {
        object? found;
        await using (var lookup = connection.CreateCommand())
        {
            lookup.Transaction = transaction;
            lookup.CommandText = "SELECT name FROM monitored_locations WHERE id = $id";
            lookup.Parameters.AddWithValue("$id", id);
            found = await lookup.ExecuteScalarAsync(cancellationToken);
        }
        if (found is null) return;
        await SqliteResourceStore.ReturnSiteReferencesToHomeBaseAsync(
            connection, transaction, id, $"site \"{found as string}\" {reason}", actor, cancellationToken);
        await using var delete = connection.CreateCommand();
        delete.Transaction = transaction;
        delete.CommandText = """
            DELETE FROM monitored_location_contacts WHERE monitored_location_id = $id;
            DELETE FROM resource_site_statuses WHERE site_id = $id;
            DELETE FROM monitored_locations WHERE id = $id;
            """;
        delete.Parameters.AddWithValue("$id", id);
        await delete.ExecuteNonQueryAsync(cancellationToken);
    }

    public async Task UpdateLocationsAsync(
        IReadOnlyList<MonitoredLocationEditRow> locations,
        IReadOnlyCollection<int> removeIds,
        AuthenticatedUser actor,
        CancellationToken cancellationToken)
    {
        await using var connection = connections.Create();
        await connection.OpenAsync(cancellationToken);
        using var transaction = connection.BeginTransaction();
        foreach (var id in removeIds.Distinct())
        {
            await DeleteSiteAsync(connection, transaction, id, "was removed in Facilities", actor, cancellationToken);
        }
        foreach (var update in locations)
        {
            if (update.Id is null)
            {
                var newName = update.Name!.Trim();
                await using (var exists = connection.CreateCommand())
                {
                    exists.Transaction = transaction;
                    exists.CommandText = "SELECT 1 FROM monitored_locations WHERE name = $name";
                    exists.Parameters.AddWithValue("$name", newName);
                    if (await exists.ExecuteScalarAsync(cancellationToken) is not null)
                    {
                        throw new ArgumentException($"A location named \"{newName}\" already exists.");
                    }
                }
                await InsertLocationAsync(
                    connection, transaction, newName, update.Latitude!.Value, update.Longitude!.Value,
                    FirstTruthy(update.LocationType, update.Type) ?? "General", FirstTruthy(update.District) ?? "Central",
                    FirstTruthy(update.Priority) ?? "P3-Moderate", cancellationToken);
                continue;
            }
            string? name;
            double? latitude;
            double? longitude;
            string? locationType;
            string? district;
            string? priority;
            await using (var query = connection.CreateCommand())
            {
                query.Transaction = transaction;
                query.CommandText = "SELECT name, lat, lon, loc_type, district, priority FROM monitored_locations WHERE id = $id";
                query.Parameters.AddWithValue("$id", update.Id.Value);
                await using var reader = await query.ExecuteReaderAsync(cancellationToken);
                if (!await reader.ReadAsync(cancellationToken))
                {
                    continue;
                }
                name = ReadString(reader, 0);
                latitude = reader.IsDBNull(1) ? null : reader.GetDouble(1);
                longitude = reader.IsDBNull(2) ? null : reader.GetDouble(2);
                locationType = ReadString(reader, 3);
                district = ReadString(reader, 4);
                priority = ReadString(reader, 5);
            }

            name = FirstTruthy(update.Name, name);
            locationType = FirstTruthy(update.LocationType, update.Type, locationType);
            district = FirstTruthy(update.District, district);
            priority = FirstTruthy(update.Priority, priority);
            if (update.Latitude is { } updatedLatitude && updatedLatitude != 0)
            {
                latitude = updatedLatitude;
            }
            if (update.Longitude is { } updatedLongitude && updatedLongitude != 0)
            {
                longitude = updatedLongitude;
            }

            await using var command = connection.CreateCommand();
            command.Transaction = transaction;
            command.CommandText = """
                UPDATE monitored_locations
                SET name = $name, lat = $lat, lon = $lon, loc_type = $loc_type,
                    district = $district, priority = $priority
                WHERE id = $id
                """;
            command.Parameters.AddWithValue("$name", (object?)name ?? DBNull.Value);
            command.Parameters.AddWithValue("$lat", (object?)latitude ?? DBNull.Value);
            command.Parameters.AddWithValue("$lon", (object?)longitude ?? DBNull.Value);
            command.Parameters.AddWithValue("$loc_type", (object?)locationType ?? DBNull.Value);
            command.Parameters.AddWithValue("$district", (object?)district ?? DBNull.Value);
            command.Parameters.AddWithValue("$priority", (object?)priority ?? DBNull.Value);
            command.Parameters.AddWithValue("$id", update.Id.Value);
            await command.ExecuteNonQueryAsync(cancellationToken);
        }
        transaction.Commit();
    }

    private static async Task InsertLocationAsync(
        SqliteConnection connection,
        SqliteTransaction transaction,
        string name,
        double latitude,
        double longitude,
        string locationType,
        string district,
        string priority,
        CancellationToken cancellationToken)
    {
        await using var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = """
            INSERT INTO monitored_locations
                (name, lat, lon, loc_type, district, priority, current_spc_risk, last_updated, under_maintenance)
            VALUES ($name, $lat, $lon, $loc_type, $district, $priority, 'None', $last_updated, 0)
            """;
        command.Parameters.AddWithValue("$name", name);
        command.Parameters.AddWithValue("$lat", latitude);
        command.Parameters.AddWithValue("$lon", longitude);
        command.Parameters.AddWithValue("$loc_type", locationType);
        command.Parameters.AddWithValue("$district", district);
        command.Parameters.AddWithValue("$priority", priority);
        command.Parameters.AddWithValue("$last_updated", FormatDate(DateTime.UtcNow));
        await command.ExecuteNonQueryAsync(cancellationToken);
    }

    private static async Task UpdateByNameAsync(
        SqliteConnection connection,
        SqliteTransaction transaction,
        string name,
        double latitude,
        double longitude,
        string locationType,
        string district,
        string priority,
        CancellationToken cancellationToken)
    {
        await using var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = """
            UPDATE monitored_locations
            SET lat = $lat, lon = $lon, loc_type = $loc_type, district = $district, priority = $priority
            WHERE name = $name
            """;
        command.Parameters.AddWithValue("$name", name);
        command.Parameters.AddWithValue("$lat", latitude);
        command.Parameters.AddWithValue("$lon", longitude);
        command.Parameters.AddWithValue("$loc_type", locationType);
        command.Parameters.AddWithValue("$district", district);
        command.Parameters.AddWithValue("$priority", priority);
        await command.ExecuteNonQueryAsync(cancellationToken);
    }

    private static async Task<bool> LocationExistsAsync(
        SqliteConnection connection,
        SqliteTransaction? transaction,
        int locationId,
        CancellationToken cancellationToken)
    {
        await using var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = "SELECT 1 FROM monitored_locations WHERE id = $id LIMIT 1";
        command.Parameters.AddWithValue("$id", locationId);
        return await command.ExecuteScalarAsync(cancellationToken) is not null;
    }

    private static async Task<IReadOnlyList<MonitoredLocationContactEntry>> ReadSiteContactsAsync(
        SqliteConnection connection,
        SqliteTransaction? transaction,
        int locationId,
        CancellationToken cancellationToken)
    {
        await using var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = """
            SELECT id, name, phone, email, sort_order
            FROM monitored_location_contacts
            WHERE monitored_location_id = $location_id
            ORDER BY sort_order, id
            """;
        command.Parameters.AddWithValue("$location_id", locationId);
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        var contacts = new List<MonitoredLocationContactEntry>();
        while (await reader.ReadAsync(cancellationToken))
        {
            contacts.Add(new MonitoredLocationContactEntry(
                reader.GetInt32(0), ReadString(reader, 1), ReadString(reader, 2),
                ReadString(reader, 3), reader.GetInt32(4)));
        }
        return contacts;
    }

    private static MonitoredLocationEntry ReadLocation(SqliteDataReader reader) => new(
        reader.GetInt32(0),
        ReadString(reader, 1),
        reader.IsDBNull(2) ? null : reader.GetDouble(2),
        reader.IsDBNull(3) ? null : reader.GetDouble(3),
        ReadString(reader, 4),
        ReadString(reader, 5),
        ReadString(reader, 6),
        ReadString(reader, 7),
        ReadDateTime(reader, 8),
        reader.IsDBNull(9) ? null : reader.GetBoolean(9),
        ReadDateTime(reader, 10),
        ReadString(reader, 11),
        ReadDateTime(reader, 12),
        ReadDateTime(reader, 13),
        ReadDateTime(reader, 14),
        ReadDateTime(reader, 15),
        ReadString(reader, 16),
        ReadDateTime(reader, 17));

    private static string? FirstTruthy(params string?[] values) =>
        values.FirstOrDefault(value => !string.IsNullOrEmpty(value));

    private static string FormatDate(DateTime value) =>
        value.ToString("yyyy-MM-dd HH:mm:ss.ffffff", CultureInfo.InvariantCulture);

    private static string? ReadString(SqliteDataReader reader, int ordinal) =>
        reader.IsDBNull(ordinal) ? null : reader.GetString(ordinal);

    private static DateTime? ReadDateTime(SqliteDataReader reader, int ordinal)
    {
        if (reader.IsDBNull(ordinal))
        {
            return null;
        }
        return DateTime.SpecifyKind(reader.GetDateTime(ordinal), DateTimeKind.Unspecified);
    }
}
