using Microsoft.Data.Sqlite;
using NocIfc.Application.Abstractions.Identity;
using NocIfc.Application.Features.Identity;
using NocIfc.Infrastructure.Persistence.Sqlite;
using Xunit;

namespace NocIfc.Api.Tests;

public sealed class SqliteUserSessionResolverTests
{
    [Fact]
    public async Task ResolvesOnlyUnexpiredSessionsWithRoleGrants()
    {
        var databasePath = Path.Combine(Path.GetTempPath(), $"noc-ifc-session-{Guid.NewGuid():N}.sqlite");
        try
        {
            await using (var connection = new SqliteConnection($"Data Source={databasePath}"))
            {
                await connection.OpenAsync();
                await using var command = connection.CreateCommand();
                command.CommandText = $"""
                    CREATE TABLE users (
                        id INTEGER PRIMARY KEY,
                        username TEXT NOT NULL,
                        is_active INTEGER NOT NULL,
                        session_token TEXT,
                        last_activity_at TEXT,
                        account_type TEXT NOT NULL DEFAULT 'individual'
                    );
                    CREATE TABLE user_sessions (
                        id INTEGER PRIMARY KEY,
                        user_id INTEGER NOT NULL,
                        token TEXT NOT NULL,
                        created_at TEXT
                    );
                    CREATE TABLE roles (id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE);
                    CREATE TABLE role_permissions (role_id INTEGER NOT NULL, permission_id TEXT NOT NULL, PRIMARY KEY (role_id, permission_id));
                    CREATE TABLE role_site_types (role_id INTEGER NOT NULL, site_type TEXT NOT NULL, PRIMARY KEY (role_id, site_type));
                    CREATE TABLE user_roles (user_id INTEGER NOT NULL, role_id INTEGER NOT NULL, PRIMARY KEY (user_id, role_id));
                    INSERT INTO roles VALUES (1, 'analyst'), (2, 'admin'), (3, 'email-sender');
                    INSERT INTO role_permissions VALUES (1, 'page.threat-telemetry'), (1, 'threat.articles.pin'),
                        (2, 'system.admin'), (3, 'email.operational.send'), (3, 'threat.articles.pin');
                    INSERT INTO role_site_types VALUES (1, 'NOC'), (3, 'SOC');
                    INSERT INTO users VALUES (1, 'operator', 1, 'legacy-token', NULL, 'individual');
                    INSERT INTO user_roles VALUES (1, 1), (1, 3), (2, 2);
                    INSERT INTO user_sessions VALUES (1, 1, '{CapabilityTokenHash.Sha256("active-token")}', strftime('%Y-%m-%d %H:%M:%f', 'now', '-23 hours'));
                    INSERT INTO user_sessions VALUES (3, 1, '{CapabilityTokenHash.Sha256("expired-token")}', strftime('%Y-%m-%d %H:%M:%f', 'now', '-25 hours'));
                    INSERT INTO user_sessions VALUES (4, 1, '{CapabilityTokenHash.Sha256("undated-token")}', NULL);
                    INSERT INTO users VALUES (2, 'admin', 1, NULL, NULL, 'individual');
                    INSERT INTO user_sessions VALUES (2, 2, '{CapabilityTokenHash.Sha256("admin-token")}', strftime('%Y-%m-%d %H:%M:%f', 'now'));
                    """;
                await command.ExecuteNonQueryAsync();
            }

            var resolver = new SqliteUserSessionResolver(
                new SqliteConnectionFactory($"sqlite:///{databasePath}"),
                new SiteTypeQueries(new StubSiteTypeDirectory(["Fiber Hut"])));

            var activeUser = await resolver.ResolveAsync("active-token", CancellationToken.None);
            var legacyUser = await resolver.ResolveAsync("legacy-token", CancellationToken.None);
            var expiredUser = await resolver.ResolveAsync("expired-token", CancellationToken.None);
            var undatedUser = await resolver.ResolveAsync("undated-token", CancellationToken.None);
            var unknownUser = await resolver.ResolveAsync("unknown-token", CancellationToken.None);
            var adminUser = await resolver.ResolveAsync("admin-token", CancellationToken.None);
            var roles = await new SqliteRoleDirectory(new SqliteConnectionFactory($"sqlite:///{databasePath}"))
                .GetAllAsync(CancellationToken.None);

            Assert.Equal("operator", activeUser?.Username);
            Assert.Equal(new[] { "analyst", "email-sender" }, activeUser?.Roles);
            Assert.Equal(
                new[] { "email.operational.send", "page.threat-telemetry", "threat.articles.pin" },
                activeUser!.Access.Permissions.Order(StringComparer.Ordinal));
            Assert.Equal(new[] { "NOC", "SOC" }, activeUser.Access.SiteTypes.Order(StringComparer.Ordinal));
            Assert.False(activeUser.IsAdministrator);
            Assert.Equal("individual", activeUser?.AccountType);
            Assert.Null(legacyUser);
            Assert.Null(expiredUser);
            Assert.Null(undatedUser);
            Assert.Null(unknownUser);
            Assert.True(adminUser!.IsAdministrator);
            Assert.True(adminUser.Access.Has("page.admin"));
            Assert.True(adminUser.Access.Has("backup.manage"));
            Assert.True(adminUser.Access.CanAccessSiteType("Fiber Hut"));
            Assert.Equal(new[] { "analyst", "admin", "email-sender" }, roles.Select(role => role.Name));
            Assert.Equal(new[] { "email.operational.send", "threat.articles.pin" }, roles[2].Permissions);

            await using var verification = new SqliteConnection($"Data Source={databasePath}");
            await verification.OpenAsync();
            await using var query = verification.CreateCommand();
            query.CommandText = "SELECT last_activity_at FROM users WHERE id = 1";
            Assert.False(string.IsNullOrWhiteSpace(Convert.ToString(await query.ExecuteScalarAsync())));
        }
        finally
        {
            File.Delete(databasePath);
        }
    }

    private sealed class StubSiteTypeDirectory(IReadOnlyList<string> siteTypes) : ISiteTypeDirectory
    {
        public Task<IReadOnlyList<string>> GetDatabaseSiteTypesAsync(CancellationToken cancellationToken) =>
            Task.FromResult(siteTypes);
    }
}
