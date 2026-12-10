using NocIfc.Tests;
using System.Text.Json;
using NocIfc.Infrastructure.Persistence.Sqlite;
using Xunit;

namespace NocIfc.Application.Tests;

public sealed class SqliteUserAdminStoreTests
{
    [Fact]
    public async Task UserMutationsRevokeSessionsAndWriteAuditInTheSameTransaction()
    {
        var databasePath = Path.Combine(Path.GetTempPath(), $"nocifc-user-admin-{Guid.NewGuid():N}.sqlite");
        using (File.Create(databasePath)) { }
        try
        {
            var connections = new SqliteConnectionFactory($"sqlite:///{databasePath}");
            await using (var connection = connections.Create())
            {
                await connection.OpenAsync();
                await using var setup = connection.CreateCommand();
                setup.CommandText = $"""
                    CREATE TABLE users (
                        id INTEGER PRIMARY KEY, username TEXT, is_active INTEGER,
                        session_token TEXT, account_type TEXT, email TEXT, email_verified_at TEXT,
                        password_hash TEXT, full_name TEXT, job_title TEXT, contact_info TEXT
                    );
                    CREATE TABLE user_sessions (id INTEGER PRIMARY KEY, user_id INTEGER, token TEXT);
                    CREATE TABLE password_reset_tokens (id INTEGER PRIMARY KEY, user_id INTEGER, used_at TEXT);
                    CREATE TABLE account_audit_events (
                        id INTEGER PRIMARY KEY, actor_user_id INTEGER, subject_user_id INTEGER,
                        event_type TEXT, event_detail TEXT, created_at TEXT
                    );
                    {TestIdentity.RoleTablesSql}
                    INSERT INTO roles VALUES (1, 'analyst'), (2, 'viewer'), (3, 'admin');
                    INSERT INTO role_permissions VALUES (3, 'system.admin');
                    INSERT INTO users VALUES (
                        1, 'operator', 1, 'legacy-token', 'individual', NULL, NULL,
                        'old-hash', 'Initial Name', 'Operator', '555-0100'
                    );
                    INSERT INTO users VALUES (2, 'root', 1, NULL, 'individual', NULL, NULL, NULL, NULL, NULL, NULL);
                    INSERT INTO user_roles VALUES (1, 1), (2, 3);
                    INSERT INTO user_sessions VALUES (1, 1, 'modern-token');
                    INSERT INTO password_reset_tokens VALUES (1, 1, NULL);
                    """;
                await setup.ExecuteNonQueryAsync();
            }

            var store = new SqliteUserAdminStore(connections);
            var target = await store.FindTargetAsync("operator", CancellationToken.None);
            Assert.NotNull(target);
            Assert.True(await store.UpdateIdentityAsync(target, "Updated Name", "Network Operator", "555-0101", 9, CancellationToken.None));
            Assert.True(await store.SetAccountTypeAsync(target, "display", 9, DateTime.UtcNow, CancellationToken.None));
            Assert.Equal(new[] { "analyst" }, target.Roles);
            Assert.True(await store.ReplaceRolesAsync(target, ["viewer", "analyst"], 9, CancellationToken.None));
            Assert.False(await store.SetActiveAsync(target, false, 9, CancellationToken.None));
            var displayTarget = target with { Roles = ["analyst", "viewer"], AccountType = "display" };
            Assert.True(await store.SetActiveAsync(displayTarget, false, 9, CancellationToken.None));
            Assert.True(await store.SetActiveAsync(displayTarget, true, 9, CancellationToken.None));
            Assert.True(await store.RevokeSessionsAsync(displayTarget, 9, CancellationToken.None));
            Assert.True(await store.AdministratorResetAsync(
                displayTarget, "new-password-hash", 9, DateTime.UtcNow, CancellationToken.None));

            await using var verify = connections.Create();
            await verify.OpenAsync();
            await using var command = verify.CreateCommand();
            command.CommandText = """
                SELECT (SELECT group_concat(role_id) FROM (SELECT role_id FROM user_roles WHERE user_id = u.id ORDER BY role_id)), u.is_active, u.session_token, u.password_hash, u.account_type,
                       u.full_name, u.job_title, u.contact_info,
                       (SELECT COUNT(*) FROM user_sessions WHERE user_id = u.id),
                       (SELECT COUNT(*) FROM account_audit_events WHERE subject_user_id = u.id),
                       (SELECT used_at FROM password_reset_tokens WHERE user_id = u.id)
                FROM users AS u WHERE u.id = 1
                """;
            await using var reader = await command.ExecuteReaderAsync();
            Assert.True(await reader.ReadAsync());
            Assert.Equal("1,2", reader.GetString(0));
            Assert.True(reader.GetBoolean(1));
            Assert.True(reader.IsDBNull(2));
            Assert.Equal("new-password-hash", reader.GetString(3));
            Assert.Equal("display", reader.GetString(4));
            Assert.Equal("Updated Name", reader.GetString(5));
            Assert.Equal("Network Operator", reader.GetString(6));
            Assert.Equal("555-0101", reader.GetString(7));
            Assert.Equal(0, reader.GetInt32(8));
            Assert.Equal(7, reader.GetInt32(9));
            Assert.False(reader.IsDBNull(10));
            await reader.DisposeAsync();

            await using var audit = verify.CreateCommand();
            audit.CommandText = "SELECT event_type, event_detail FROM account_audit_events ORDER BY id";
            await using var auditReader = await audit.ExecuteReaderAsync();
            Assert.True(await auditReader.ReadAsync());
            Assert.Equal("user_profile_updated", auditReader.GetString(0));
            Assert.True(await auditReader.ReadAsync());
            Assert.Equal("account_type_changed", auditReader.GetString(0));
            using var accountTypeDetail = JsonDocument.Parse(auditReader.GetString(1));
            Assert.Equal("individual", accountTypeDetail.RootElement.GetProperty("from").GetString());
            Assert.Equal("display", accountTypeDetail.RootElement.GetProperty("to").GetString());
            Assert.True(await auditReader.ReadAsync());
            Assert.Equal("user_role_changed", auditReader.GetString(0));
            using var detail = JsonDocument.Parse(auditReader.GetString(1));
            Assert.Equal("analyst", detail.RootElement.GetProperty("from")[0].GetString());
            Assert.Equal("viewer", detail.RootElement.GetProperty("added")[0].GetString());
            Assert.Empty(detail.RootElement.GetProperty("removed").EnumerateArray());
            Assert.True(await auditReader.ReadAsync());
            Assert.Equal("user_disabled", auditReader.GetString(0));
            Assert.True(await auditReader.ReadAsync());
            Assert.Equal("user_activated", auditReader.GetString(0));
            Assert.True(await auditReader.ReadAsync());
            Assert.Equal("user_sessions_revoked", auditReader.GetString(0));
            Assert.True(await auditReader.ReadAsync());
            Assert.Equal("administrator_password_reset", auditReader.GetString(0));
        }
        finally
        {
            File.Delete(databasePath);
        }
    }

    [Fact]
    public async Task ChangesThatRemoveTheLastActiveAdministratorAreRolledBack()
    {
        var databasePath = Path.Combine(Path.GetTempPath(), $"nocifc-last-admin-{Guid.NewGuid():N}.sqlite");
        using (File.Create(databasePath)) { }
        try
        {
            var connections = new SqliteConnectionFactory($"sqlite:///{databasePath}");
            await using (var connection = connections.Create())
            {
                await connection.OpenAsync();
                await using var setup = connection.CreateCommand();
                setup.CommandText = $"""
                    CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, is_active INTEGER, session_token TEXT,
                        account_type TEXT, email TEXT, email_verified_at TEXT);
                    CREATE TABLE user_sessions (id INTEGER PRIMARY KEY, user_id INTEGER, token TEXT);
                    CREATE TABLE account_audit_events (id INTEGER PRIMARY KEY, actor_user_id INTEGER, subject_user_id INTEGER,
                        event_type TEXT, event_detail TEXT, created_at TEXT);
                    {TestIdentity.RoleTablesSql}
                    INSERT INTO roles VALUES (1, 'admin'), (2, 'analyst');
                    INSERT INTO role_permissions VALUES (1, 'system.admin');
                    INSERT INTO users VALUES (1, 'root', 1, NULL, 'individual', NULL, NULL);
                    INSERT INTO user_roles VALUES (1, 1);
                    """;
                await setup.ExecuteNonQueryAsync();
            }

            var store = new SqliteUserAdminStore(connections);
            var root = (await store.FindTargetAsync("root", CancellationToken.None))!;
            await Assert.ThrowsAsync<NocIfc.Application.Abstractions.Identity.LastAdministratorException>(
                () => store.ReplaceRolesAsync(root, ["analyst"], 9, CancellationToken.None));
            await Assert.ThrowsAsync<NocIfc.Application.Abstractions.Identity.LastAdministratorException>(
                () => store.SetActiveAsync(root, false, 9, CancellationToken.None));

            var after = (await store.FindTargetAsync("root", CancellationToken.None))!;
            Assert.Equal(new[] { "admin" }, after.Roles);
            await using var verify = connections.Create();
            await verify.OpenAsync();
            await using var command = verify.CreateCommand();
            command.CommandText = "SELECT is_active || '/' || (SELECT count(*) FROM account_audit_events) FROM users WHERE id = 1";
            Assert.Equal("1/0", Convert.ToString(await command.ExecuteScalarAsync()));
        }
        finally
        {
            File.Delete(databasePath);
        }
    }


    [Fact]
    public async Task RoleDeletionRefusesReferencedRolesAndRemovesGrantsWithAudit()
    {
        var databasePath = Path.Combine(Path.GetTempPath(), $"nocifc-role-delete-{Guid.NewGuid():N}.sqlite");
        using (File.Create(databasePath)) { }
        try
        {
            var connections = new SqliteConnectionFactory($"sqlite:///{databasePath}");
            await using (var connection = connections.Create())
            {
                await connection.OpenAsync();
                await using var setup = connection.CreateCommand();
                setup.CommandText = $"""
                    CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, is_active INTEGER);
                    CREATE TABLE registration_invites (id INTEGER PRIMARY KEY, role TEXT, used_at TEXT, revoked_at TEXT, expires_at TEXT);
                    CREATE TABLE account_audit_events (id INTEGER PRIMARY KEY, actor_user_id INTEGER, subject_user_id INTEGER,
                        event_type TEXT, event_detail TEXT, created_at TEXT);
                    {TestIdentity.RoleTablesSql}
                    INSERT INTO roles VALUES (1, 'admin'), (2, 'assigned'), (3, 'invited'), (4, 'unused');
                    INSERT INTO role_permissions VALUES (1, 'system.admin'), (4, 'page.dashboards'), (4, 'reports.generate');
                    INSERT INTO role_site_types VALUES (4, 'NOC');
                    INSERT INTO users VALUES (1, 'root', 1), (2, 'alice', 1);
                    INSERT INTO user_roles VALUES (1, 1), (2, 2);
                    INSERT INTO registration_invites VALUES (1, 'invited', NULL, NULL, '2999-01-01 00:00:00.000000'),
                        (2, 'unused', NULL, '2026-01-01 00:00:00.000000', '2999-01-01 00:00:00.000000');
                    """;
                await setup.ExecuteNonQueryAsync();
            }

            var roles = new SqliteRoleDirectory(connections);
            Assert.Equal(new NocIfc.Application.Abstractions.Identity.RoleDeleteResult(NocIfc.Application.Abstractions.Identity.RoleDeleteStatus.InUse, 1, 0),
                await roles.DeleteAsync("assigned", 9, CancellationToken.None));
            Assert.Equal(new NocIfc.Application.Abstractions.Identity.RoleDeleteResult(NocIfc.Application.Abstractions.Identity.RoleDeleteStatus.InUse, 0, 1),
                await roles.DeleteAsync("invited", 9, CancellationToken.None));
            Assert.Equal(NocIfc.Application.Abstractions.Identity.RoleDeleteStatus.NotFound,
                (await roles.DeleteAsync("missing", 9, CancellationToken.None)).Status);
            Assert.Equal(NocIfc.Application.Abstractions.Identity.RoleDeleteStatus.Deleted,
                (await roles.DeleteAsync("unused", 9, CancellationToken.None)).Status);

            Assert.Equal(new[] { "admin", "assigned", "invited" }, (await roles.GetAllAsync(CancellationToken.None)).Select(role => role.Name));
            await using var verify = connections.Create();
            await verify.OpenAsync();
            await using var command = verify.CreateCommand();
            command.CommandText = """
                SELECT (SELECT count(*) FROM role_permissions WHERE role_id = 4) || '/' || (SELECT count(*) FROM role_site_types WHERE role_id = 4),
                       (SELECT event_detail FROM account_audit_events WHERE event_type = 'role_deleted')
                """;
            await using var reader = await command.ExecuteReaderAsync();
            Assert.True(await reader.ReadAsync());
            Assert.Equal("0/0", reader.GetString(0));
            using var detail = JsonDocument.Parse(reader.GetString(1));
            Assert.Equal("unused", detail.RootElement.GetProperty("role").GetString());
            Assert.Equal(2, detail.RootElement.GetProperty("removed").GetArrayLength());
        }
        finally
        {
            File.Delete(databasePath);
        }
    }

}
