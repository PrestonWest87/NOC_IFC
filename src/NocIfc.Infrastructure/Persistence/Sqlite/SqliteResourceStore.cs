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
/// </summary>
public sealed class SqliteResourceStore(SqliteConnectionFactory connections) : IResourceStore
{
    private const string EquipmentSelect = """
        SELECT e.id, e.name, e.category, e.status, e.status_description, e.location_kind,
               e.site_id, s.name, e.tech_id, p.name, p.site_kind, p.site_id, ps.name,
               e.offsite_custodian, e.created_at, e.updated_at, e.updated_by
        FROM equipment AS e
        LEFT JOIN monitored_locations AS s ON s.id = e.site_id
        LEFT JOIN personnel AS p ON p.id = e.tech_id
        LEFT JOIN monitored_locations AS ps ON ps.id = p.site_id
        """;

    private const string PersonnelSelect = """
        SELECT p.id, p.name, p.contact, p.status, p.site_kind, p.site_id, s.name,
               p.created_at, p.updated_at, p.updated_by
        FROM personnel AS p
        LEFT JOIN monitored_locations AS s ON s.id = p.site_id
        """;

    private static readonly JsonSerializerOptions AuditJson = new() { PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower };

    public async Task<IReadOnlyList<EquipmentEntry>> GetEquipmentAsync(CancellationToken cancellationToken)
    {
        await using var connection = await OpenAsync(cancellationToken);
        return await ReadEquipmentAsync(connection, null, null, cancellationToken);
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
                    site_id, tech_id, offsite_custodian, created_at, updated_at, updated_by)
                VALUES ($name, $category, $status, $description, $kind,
                    $site_id, $tech_id, $custodian, $now, $now, $updated_by)
                """;
            AddEquipmentParameters(insert, value, now, actor.Username);
            await insert.ExecuteNonQueryAsync(cancellationToken);
        }
        var id = await LastInsertIdAsync(connection, transaction, cancellationToken);
        var created = (await ReadEquipmentAsync(connection, transaction, id, cancellationToken)).Single();
        await AuditAsync(connection, transaction, actor, "resource_equipment_created", "equipment", id, null, created, cancellationToken);
        transaction.Commit();
        return created;
    }

    public async Task<EquipmentEntry?> UpdateEquipmentAsync(
        int id, EquipmentValue value, AuthenticatedUser actor, CancellationToken cancellationToken)
    {
        await using var connection = await OpenAsync(cancellationToken);
        using var transaction = connection.BeginTransaction();
        var before = (await ReadEquipmentAsync(connection, transaction, id, cancellationToken)).SingleOrDefault();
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
                    offsite_custodian = $custodian, updated_at = $now, updated_by = $updated_by
                WHERE id = $id
                """;
            AddEquipmentParameters(update, value, FormatDate(DateTime.UtcNow), actor.Username);
            update.Parameters.AddWithValue("$id", id);
            await update.ExecuteNonQueryAsync(cancellationToken);
        }
        var after = (await ReadEquipmentAsync(connection, transaction, id, cancellationToken)).Single();
        await AuditAsync(connection, transaction, actor, "resource_equipment_updated", "equipment", id, before, after, cancellationToken);
        transaction.Commit();
        return after;
    }

    public async Task<bool> DeleteEquipmentAsync(int id, AuthenticatedUser actor, CancellationToken cancellationToken)
    {
        await using var connection = await OpenAsync(cancellationToken);
        using var transaction = connection.BeginTransaction();
        var before = (await ReadEquipmentAsync(connection, transaction, id, cancellationToken)).SingleOrDefault();
        if (before is null)
        {
            return false;
        }
        await ExecuteByIdAsync(connection, transaction, "DELETE FROM equipment WHERE id = $id", id, cancellationToken);
        await AuditAsync(connection, transaction, actor, "resource_equipment_deleted", "equipment", id, before, null, cancellationToken);
        transaction.Commit();
        return true;
    }

    public async Task<IReadOnlyList<PersonnelEntry>> GetPersonnelAsync(CancellationToken cancellationToken)
    {
        await using var connection = await OpenAsync(cancellationToken);
        return await ReadPersonnelAsync(connection, null, null, cancellationToken);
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
                INSERT INTO personnel (name, contact, status, site_kind, site_id, created_at, updated_at, updated_by)
                VALUES ($name, $contact, $status, $kind, $site_id, $now, $now, $updated_by)
                """;
            AddPersonnelParameters(insert, value, now, actor.Username);
            await insert.ExecuteNonQueryAsync(cancellationToken);
        }
        var id = await LastInsertIdAsync(connection, transaction, cancellationToken);
        var created = (await ReadPersonnelAsync(connection, transaction, id, cancellationToken)).Single();
        await AuditAsync(connection, transaction, actor, "resource_personnel_created", "personnel", id, null, created, cancellationToken);
        transaction.Commit();
        return created;
    }

    public async Task<PersonnelEntry?> UpdatePersonnelAsync(
        int id, PersonnelValue value, AuthenticatedUser actor, CancellationToken cancellationToken)
    {
        await using var connection = await OpenAsync(cancellationToken);
        using var transaction = connection.BeginTransaction();
        var before = (await ReadPersonnelAsync(connection, transaction, id, cancellationToken)).SingleOrDefault();
        if (before is null)
        {
            return null;
        }
        await EnsureSiteExistsAsync(connection, transaction, value.SiteId, cancellationToken);
        await using (var update = connection.CreateCommand())
        {
            update.Transaction = transaction;
            update.CommandText = """
                UPDATE personnel
                SET name = $name, contact = $contact, status = $status, site_kind = $kind,
                    site_id = $site_id, updated_at = $now, updated_by = $updated_by
                WHERE id = $id
                """;
            AddPersonnelParameters(update, value, FormatDate(DateTime.UtcNow), actor.Username);
            update.Parameters.AddWithValue("$id", id);
            await update.ExecuteNonQueryAsync(cancellationToken);
        }
        var after = (await ReadPersonnelAsync(connection, transaction, id, cancellationToken)).Single();
        await AuditAsync(connection, transaction, actor, "resource_personnel_updated", "personnel", id, before, after, cancellationToken);
        transaction.Commit();
        return after;
    }

    public async Task<bool> DeletePersonnelAsync(int id, AuthenticatedUser actor, CancellationToken cancellationToken)
    {
        await using var connection = await OpenAsync(cancellationToken);
        using var transaction = connection.BeginTransaction();
        var before = (await ReadPersonnelAsync(connection, transaction, id, cancellationToken)).SingleOrDefault();
        if (before is null)
        {
            return false;
        }
        var held = new List<string>();
        await using (var query = connection.CreateCommand())
        {
            query.Transaction = transaction;
            query.CommandText = "SELECT name FROM equipment WHERE tech_id = $id ORDER BY name";
            query.Parameters.AddWithValue("$id", id);
            await using var reader = await query.ExecuteReaderAsync(cancellationToken);
            while (await reader.ReadAsync(cancellationToken)) held.Add(reader.GetString(0));
        }
        if (held.Count > 0)
        {
            throw new InvalidOperationException(
                $"{before.Name} still holds equipment ({DescribeNames(held)}). Reassign it before deleting this tech.");
        }
        await ExecuteByIdAsync(connection, transaction, "DELETE FROM personnel WHERE id = $id", id, cancellationToken);
        await AuditAsync(connection, transaction, actor, "resource_personnel_deleted", "personnel", id, before, null, cancellationToken);
        transaction.Commit();
        return true;
    }

    /// <summary>Lists up to five names, then a count of the rest.</summary>
    internal static string DescribeNames(IReadOnlyList<string> names) =>
        names.Count <= 5 ? string.Join(", ", names) : $"{string.Join(", ", names.Take(5))} and {names.Count - 5} more";

    private async Task<SqliteConnection> OpenAsync(CancellationToken cancellationToken)
    {
        var connection = connections.Create();
        await connection.OpenAsync(cancellationToken);
        return connection;
    }

    private static async Task EnsureEquipmentTargetsExistAsync(
        SqliteConnection connection, SqliteTransaction transaction, EquipmentValue value, CancellationToken cancellationToken)
    {
        await EnsureSiteExistsAsync(connection, transaction, value.SiteId, cancellationToken);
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
        command.Parameters.AddWithValue("$now", now);
        command.Parameters.AddWithValue("$updated_by", username);
    }

    private static void AddPersonnelParameters(SqliteCommand command, PersonnelValue value, string now, string username)
    {
        command.Parameters.AddWithValue("$name", value.Name);
        command.Parameters.AddWithValue("$contact", value.Contact);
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
        int id,
        T? before,
        T? after,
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
        audit.Parameters.AddWithValue("$detail", JsonSerializer.Serialize(new { resource, id, before, after }, AuditJson));
        audit.Parameters.AddWithValue("$created_at", FormatDate(DateTime.UtcNow));
        await audit.ExecuteNonQueryAsync(cancellationToken);
    }

    private static async Task<IReadOnlyList<EquipmentEntry>> ReadEquipmentAsync(
        SqliteConnection connection, SqliteTransaction? transaction, int? id, CancellationToken cancellationToken)
    {
        await using var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = EquipmentSelect + (id is null ? " ORDER BY e.name COLLATE NOCASE, e.id" : " WHERE e.id = $id");
        if (id is not null) command.Parameters.AddWithValue("$id", id.Value);
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        var rows = new List<EquipmentEntry>();
        while (await reader.ReadAsync(cancellationToken))
        {
            rows.Add(new EquipmentEntry(
                reader.GetInt32(0), reader.GetString(1), reader.GetString(2), reader.GetString(3),
                reader.GetString(4), reader.GetString(5), ReadInt(reader, 6), ReadString(reader, 7),
                ReadInt(reader, 8), ReadString(reader, 9), ReadString(reader, 10), ReadInt(reader, 11),
                ReadString(reader, 12), ReadString(reader, 13), ReadDateTime(reader, 14),
                ReadDateTime(reader, 15), ReadString(reader, 16)));
        }
        return rows;
    }

    private static async Task<IReadOnlyList<PersonnelEntry>> ReadPersonnelAsync(
        SqliteConnection connection, SqliteTransaction? transaction, int? id, CancellationToken cancellationToken)
    {
        await using var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = PersonnelSelect + (id is null ? " ORDER BY p.name COLLATE NOCASE, p.id" : " WHERE p.id = $id");
        if (id is not null) command.Parameters.AddWithValue("$id", id.Value);
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        var rows = new List<PersonnelEntry>();
        while (await reader.ReadAsync(cancellationToken))
        {
            rows.Add(new PersonnelEntry(
                reader.GetInt32(0), reader.GetString(1), reader.GetString(2), reader.GetString(3),
                reader.GetString(4), ReadInt(reader, 5), ReadString(reader, 6), ReadDateTime(reader, 7),
                ReadDateTime(reader, 8), ReadString(reader, 9)));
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
