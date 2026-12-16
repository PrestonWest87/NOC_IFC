using System.Globalization;
using Microsoft.Data.Sqlite;
using NocIfc.Application.Abstractions.Identity;
using NocIfc.Application.Features.Identity;
using NocIfc.Domain.Identity;

namespace NocIfc.Infrastructure.Persistence.Sqlite;

// Resolves the session's user and effective access (union of all assigned roles) on every request,
// so role and grant changes apply immediately without signing in again.
public sealed class SqliteUserSessionResolver(SqliteConnectionFactory connections, SiteTypeQueries siteTypes) : IUserSessionResolver
{
    public static readonly TimeSpan SessionLifetime = TimeSpan.FromHours(24);

    private static readonly string UserQuery = $"""
        SELECT u.id, u.username, {SqliteRoleAssignments.RoleSetSql("u.id")}, u.is_active, u.last_activity_at,
               {SqliteRoleAssignments.PermissionSetSql("u.id")}, {SqliteRoleAssignments.SiteTypeSetSql("u.id")}, u.account_type
        FROM users AS u
        WHERE u.is_active = 1
          AND EXISTS (
            SELECT 1 FROM user_sessions AS s
            WHERE s.user_id = u.id AND s.token = $token AND s.created_at >= $cutoff
          )
        LIMIT 1
        """;

    public async Task<AuthenticatedUser?> ResolveAsync(string token, CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(token))
        {
            return null;
        }

        await using var connection = connections.Create();
        await connection.OpenAsync(cancellationToken);
        AuthenticatedUser user;
        string? lastActivity;

        await using (var command = connection.CreateCommand())
        {
            command.CommandText = UserQuery;
            command.Parameters.AddWithValue("$token", CapabilityTokenHash.Sha256(token));
            command.Parameters.AddWithValue(
                "$cutoff",
                (DateTime.UtcNow - SessionLifetime).ToString("yyyy-MM-dd HH:mm:ss.ffffff", CultureInfo.InvariantCulture));
            await using var reader = await command.ExecuteReaderAsync(cancellationToken);
            if (!await reader.ReadAsync(cancellationToken))
            {
                return null;
            }

            user = new AuthenticatedUser(
                reader.GetInt32(0),
                reader.GetString(1),
                SqliteRoleAssignments.ParseRoleSet(reader, 2),
                new EffectiveAccess(
                    SqliteRoleAssignments.ParseRoleSet(reader, 5),
                    SqliteRoleAssignments.ParseRoleSet(reader, 6)),
                reader.IsDBNull(7) ? "individual" : reader.GetString(7));
            lastActivity = reader.IsDBNull(4)
                ? null
                : Convert.ToString(reader.GetValue(4), CultureInfo.InvariantCulture);
        }

        if (NeedsActivityRefresh(lastActivity))
        {
            await using var update = connection.CreateCommand();
            update.CommandText = "UPDATE users SET last_activity_at = $last_activity WHERE id = $user_id";
            update.Parameters.AddWithValue(
                "$last_activity",
                DateTime.UtcNow.ToString("yyyy-MM-dd HH:mm:ss.ffffff", CultureInfo.InvariantCulture));
            update.Parameters.AddWithValue("$user_id", user.Id);
            await update.ExecuteNonQueryAsync(cancellationToken);
        }

        if (user.IsAdministrator)
        {
            user = user with { Access = PermissionCatalog.ExpandAdministrator(await siteTypes.ExecuteAsync(cancellationToken)) };
        }

        return user;
    }

    private static bool NeedsActivityRefresh(string? value) =>
        !DateTime.TryParse(
            value,
            CultureInfo.InvariantCulture,
            DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal,
            out var lastActivity)
        || lastActivity <= DateTime.UtcNow.AddMinutes(-5);
}
