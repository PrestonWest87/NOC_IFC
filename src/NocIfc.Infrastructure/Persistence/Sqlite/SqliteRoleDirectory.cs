using System.Globalization;
using System.Text.Json;
using Microsoft.Data.Sqlite;
using NocIfc.Application.Abstractions.Identity;
using NocIfc.Domain.Identity;

namespace NocIfc.Infrastructure.Persistence.Sqlite;

public sealed class SqliteRoleDirectory(SqliteConnectionFactory connections) : IRoleDirectory, IRoleWriter
{
    public async Task<IReadOnlyList<RoleDefinition>> GetAllAsync(CancellationToken cancellationToken)
    {
        await using var connection = connections.Create();
        await connection.OpenAsync(cancellationToken);
        var permissions = await ReadGrantsAsync(connection, "SELECT role_id, permission_id FROM role_permissions ORDER BY permission_id", cancellationToken);
        var siteTypes = await ReadGrantsAsync(connection, "SELECT role_id, site_type FROM role_site_types ORDER BY site_type", cancellationToken);

        await using var command = connection.CreateCommand();
        command.CommandText = "SELECT id, name FROM roles ORDER BY id";
        var roles = new List<RoleDefinition>();
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        while (await reader.ReadAsync(cancellationToken))
        {
            var id = reader.GetInt32(0);
            roles.Add(new RoleDefinition(
                id,
                reader.GetString(1),
                permissions.GetValueOrDefault(id) ?? [],
                siteTypes.GetValueOrDefault(id) ?? []));
        }

        return roles;
    }

    public async Task<bool> CreateAsync(RoleDefinition role, int actorUserId, CancellationToken cancellationToken)
    {
        await using var connection = connections.Create();
        await connection.OpenAsync(cancellationToken);
        using var transaction = connection.BeginTransaction();
        await using var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = """
            INSERT INTO roles (name)
            SELECT $name WHERE NOT EXISTS (SELECT 1 FROM roles WHERE lower(name) = lower($name))
            RETURNING id
            """;
        command.Parameters.AddWithValue("$name", role.Name);
        if (await command.ExecuteScalarAsync(cancellationToken) is not long id)
        {
            return false;
        }

        await WriteGrantsAsync(connection, transaction, (int)id, role, cancellationToken);
        await AuditAsync(connection, transaction, actorUserId, "role_created",
            new { role = role.Name, added = role.Permissions, removed = Array.Empty<string>(), site_types = role.SiteTypes },
            cancellationToken);
        transaction.Commit();
        return true;
    }

    public async Task<bool> UpdateAsync(RoleDefinition role, int actorUserId, CancellationToken cancellationToken)
    {
        await using var connection = connections.Create();
        await connection.OpenAsync(cancellationToken);
        using var transaction = connection.BeginTransaction();
        int id;
        await using (var lookup = connection.CreateCommand())
        {
            lookup.Transaction = transaction;
            lookup.CommandText = "SELECT id FROM roles WHERE name = $name";
            lookup.Parameters.AddWithValue("$name", role.Name);
            if (await lookup.ExecuteScalarAsync(cancellationToken) is not long found)
            {
                return false;
            }
            id = (int)found;
        }

        var before = await ReadRolePermissionsAsync(connection, transaction, id, cancellationToken);
        await WriteGrantsAsync(connection, transaction, id, role, cancellationToken);
        await SqliteRoleAssignments.EnsureAdministratorRemainsAsync(connection, transaction, cancellationToken);
        await AuditAsync(connection, transaction, actorUserId, "role_updated",
            new
            {
                role = role.Name,
                added = role.Permissions.Except(before, StringComparer.Ordinal).ToArray(),
                removed = before.Except(role.Permissions, StringComparer.Ordinal).ToArray(),
                site_types = role.SiteTypes,
            },
            cancellationToken);
        transaction.Commit();
        return true;
    }

    public async Task<RoleDeleteResult> DeleteAsync(string name, int actorUserId, CancellationToken cancellationToken)
    {
        await using var connection = connections.Create();
        await connection.OpenAsync(cancellationToken);
        using var transaction = connection.BeginTransaction();
        int id;
        await using (var lookup = connection.CreateCommand())
        {
            lookup.Transaction = transaction;
            lookup.CommandText = "SELECT id FROM roles WHERE name = $name";
            lookup.Parameters.AddWithValue("$name", name);
            if (await lookup.ExecuteScalarAsync(cancellationToken) is not long found)
            {
                return new RoleDeleteResult(RoleDeleteStatus.NotFound);
            }
            id = (int)found;
        }

        int assigned;
        int invitations;
        await using (var usage = connection.CreateCommand())
        {
            usage.Transaction = transaction;
            usage.CommandText = """
                SELECT (SELECT count(*) FROM user_roles WHERE role_id = $role_id),
                       (SELECT count(*) FROM registration_invites
                        WHERE role = $name AND used_at IS NULL AND revoked_at IS NULL AND expires_at > $now)
                """;
            usage.Parameters.AddWithValue("$role_id", id);
            usage.Parameters.AddWithValue("$name", name);
            usage.Parameters.AddWithValue("$now", DateTime.UtcNow.ToString("yyyy-MM-dd HH:mm:ss.ffffff", CultureInfo.InvariantCulture));
            await using var reader = await usage.ExecuteReaderAsync(cancellationToken);
            await reader.ReadAsync(cancellationToken);
            assigned = reader.GetInt32(0);
            invitations = reader.GetInt32(1);
        }
        if (assigned > 0 || invitations > 0)
        {
            return new RoleDeleteResult(RoleDeleteStatus.InUse, assigned, invitations);
        }

        var permissions = await ReadRolePermissionsAsync(connection, transaction, id, cancellationToken);
        await ExecuteAsync(connection, transaction, "DELETE FROM role_permissions WHERE role_id = $role_id", id, null, cancellationToken);
        await ExecuteAsync(connection, transaction, "DELETE FROM role_site_types WHERE role_id = $role_id", id, null, cancellationToken);
        await ExecuteAsync(connection, transaction, "DELETE FROM roles WHERE id = $role_id", id, null, cancellationToken);
        await SqliteRoleAssignments.EnsureAdministratorRemainsAsync(connection, transaction, cancellationToken);
        await AuditAsync(connection, transaction, actorUserId, "role_deleted",
            new { role = name, added = Array.Empty<string>(), removed = permissions },
            cancellationToken);
        transaction.Commit();
        return new RoleDeleteResult(RoleDeleteStatus.Deleted);
    }

    private static async Task WriteGrantsAsync(
        SqliteConnection connection,
        SqliteTransaction transaction,
        int roleId,
        RoleDefinition role,
        CancellationToken cancellationToken)
    {
        await ExecuteAsync(connection, transaction, "DELETE FROM role_permissions WHERE role_id = $role_id", roleId, null, cancellationToken);
        await ExecuteAsync(connection, transaction, "DELETE FROM role_site_types WHERE role_id = $role_id", roleId, null, cancellationToken);
        foreach (var permission in role.Permissions.Distinct(StringComparer.Ordinal))
        {
            await ExecuteAsync(connection, transaction,
                "INSERT INTO role_permissions (role_id, permission_id) VALUES ($role_id, $value)", roleId, permission, cancellationToken);
        }
        foreach (var siteType in role.SiteTypes.Distinct(StringComparer.Ordinal))
        {
            await ExecuteAsync(connection, transaction,
                "INSERT INTO role_site_types (role_id, site_type) VALUES ($role_id, $value)", roleId, siteType, cancellationToken);
        }
    }

    private static async Task<Dictionary<int, List<string>>> ReadGrantsAsync(
        SqliteConnection connection,
        string sql,
        CancellationToken cancellationToken)
    {
        var grants = new Dictionary<int, List<string>>();
        await using var command = connection.CreateCommand();
        command.CommandText = sql;
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        while (await reader.ReadAsync(cancellationToken))
        {
            var roleId = reader.GetInt32(0);
            if (!grants.TryGetValue(roleId, out var values))
            {
                grants[roleId] = values = [];
            }
            values.Add(reader.GetString(1));
        }
        return grants;
    }

    private static async Task<List<string>> ReadRolePermissionsAsync(
        SqliteConnection connection,
        SqliteTransaction transaction,
        int roleId,
        CancellationToken cancellationToken)
    {
        await using var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = "SELECT permission_id FROM role_permissions WHERE role_id = $role_id";
        command.Parameters.AddWithValue("$role_id", roleId);
        var values = new List<string>();
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        while (await reader.ReadAsync(cancellationToken)) values.Add(reader.GetString(0));
        return values;
    }

    private static async Task ExecuteAsync(
        SqliteConnection connection,
        SqliteTransaction transaction,
        string sql,
        int roleId,
        string? value,
        CancellationToken cancellationToken)
    {
        await using var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = sql;
        command.Parameters.AddWithValue("$role_id", roleId);
        if (value is not null) command.Parameters.AddWithValue("$value", value);
        await command.ExecuteNonQueryAsync(cancellationToken);
    }

    private static async Task AuditAsync(
        SqliteConnection connection,
        SqliteTransaction transaction,
        int actorUserId,
        string eventType,
        object detail,
        CancellationToken cancellationToken)
    {
        await using var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = """
            INSERT INTO account_audit_events (actor_user_id, subject_user_id, event_type, event_detail, created_at)
            VALUES ($actor_id, NULL, $event_type, $event_detail, $created_at)
            """;
        command.Parameters.AddWithValue("$actor_id", actorUserId > 0 ? actorUserId : DBNull.Value);
        command.Parameters.AddWithValue("$event_type", eventType);
        command.Parameters.AddWithValue("$event_detail", JsonSerializer.Serialize(detail));
        command.Parameters.AddWithValue("$created_at", DateTime.UtcNow.ToString("yyyy-MM-dd HH:mm:ss.ffffff", CultureInfo.InvariantCulture));
        await command.ExecuteNonQueryAsync(cancellationToken);
    }
}
