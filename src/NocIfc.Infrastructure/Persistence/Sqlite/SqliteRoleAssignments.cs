using Microsoft.Data.Sqlite;
using NocIfc.Application.Abstractions.Identity;
using NocIfc.Domain.Identity;

namespace NocIfc.Infrastructure.Persistence.Sqlite;

// Shared SQL for user_roles / role_permissions used by the identity stores.
internal static class SqliteRoleAssignments
{
    private const char Separator = '\u001f';

    // The user's role names, sorted and joined; NULL when the user has no roles. Used as an
    // optimistic-concurrency guard ("roles unchanged since the target was read").
    public static string RoleSetSql(string userIdColumn) => $"""
        (SELECT group_concat(name, char(31)) FROM (
            SELECT r.name FROM user_roles AS ur JOIN roles AS r ON r.id = ur.role_id
            WHERE ur.user_id = {userIdColumn} ORDER BY r.name))
        """;

    // Distinct permission IDs / site types across the user's roles, joined like RoleSetSql.
    public static string PermissionSetSql(string userIdColumn) => $"""
        (SELECT group_concat(permission_id, char(31)) FROM (
            SELECT DISTINCT rp.permission_id FROM user_roles AS ur
            JOIN role_permissions AS rp ON rp.role_id = ur.role_id
            WHERE ur.user_id = {userIdColumn} ORDER BY 1))
        """;

    public static string SiteTypeSetSql(string userIdColumn) => $"""
        (SELECT group_concat(site_type, char(31)) FROM (
            SELECT DISTINCT rs.site_type FROM user_roles AS ur
            JOIN role_site_types AS rs ON rs.role_id = ur.role_id
            WHERE ur.user_id = {userIdColumn} ORDER BY 1))
        """;

    public static object RoleSetKey(IReadOnlyList<string> roles) =>
        roles.Count == 0
            ? DBNull.Value
            : string.Join(Separator, roles.Order(StringComparer.Ordinal));

    public static IReadOnlyList<string> ParseRoleSet(SqliteDataReader reader, int ordinal) =>
        reader.IsDBNull(ordinal) ? [] : reader.GetString(ordinal).Split(Separator);

    public static async Task ReplaceUserRolesAsync(
        SqliteConnection connection,
        SqliteTransaction transaction,
        int userId,
        IReadOnlyList<string> roleNames,
        CancellationToken cancellationToken)
    {
        await using (var delete = connection.CreateCommand())
        {
            delete.Transaction = transaction;
            delete.CommandText = "DELETE FROM user_roles WHERE user_id = $user_id";
            delete.Parameters.AddWithValue("$user_id", userId);
            await delete.ExecuteNonQueryAsync(cancellationToken);
        }
        foreach (var name in roleNames)
        {
            await using var insert = connection.CreateCommand();
            insert.Transaction = transaction;
            insert.CommandText = "INSERT OR IGNORE INTO user_roles (user_id, role_id) SELECT $user_id, id FROM roles WHERE name = $name";
            insert.Parameters.AddWithValue("$user_id", userId);
            insert.Parameters.AddWithValue("$name", name);
            await insert.ExecuteNonQueryAsync(cancellationToken);
        }
    }

    // FR-006: call after a write and before commit; throwing leaves the transaction uncommitted.
    public static async Task EnsureAdministratorRemainsAsync(
        SqliteConnection connection,
        SqliteTransaction transaction,
        CancellationToken cancellationToken)
    {
        await using var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = """
            SELECT EXISTS (
                SELECT 1 FROM users AS u
                JOIN user_roles AS ur ON ur.user_id = u.id
                JOIN role_permissions AS rp ON rp.role_id = ur.role_id
                WHERE u.is_active = 1 AND rp.permission_id = $permission)
            """;
        command.Parameters.AddWithValue("$permission", EffectiveAccess.SystemAdmin);
        if (Convert.ToInt64(await command.ExecuteScalarAsync(cancellationToken)) == 0)
        {
            throw new LastAdministratorException();
        }
    }
}
