using NocIfc.Application.Abstractions.Identity;
using NocIfc.Application.Features.Identity;
using NocIfc.Infrastructure.Persistence.EntityFramework;
using NocIfc.Infrastructure.Persistence.Sqlite;
using NocIfc.Infrastructure.Security;
using Xunit;

namespace NocIfc.Application.Tests;

public sealed class SqliteMicrosoftSsoStoreTests
{
    private const string PasswordHash = "$2b$04$0nVrv8HTA99lGMsDPALhUeDuvupAJyGHc/ctBUpsRUFszYNf2IwK6";
    private const string Password = "NocIfc login compatibility test";
    private const string TenantId = "11111111-1111-4111-8111-111111111111";
    private const string ObjectId = "22222222-2222-4222-8222-222222222222";
    private const string OtherObjectId = "44444444-4444-4444-8444-444444444444";

    [Fact]
    public async Task FirstSignInRequiresLocalPasswordThenExchangesSingleUseHandoffs()
    {
        var workspace = Directory.CreateTempSubdirectory("nocifc-microsoft-sso-");
        var databasePath = Path.Combine(workspace.FullName, "database.sqlite");
        using (File.Create(databasePath)) { }
        try
        {
            DatabaseMigrator.Migrate(databasePath);
            var connections = new SqliteConnectionFactory($"sqlite:///{databasePath}");
            await AddUserAsync(connections);
            var store = new SqliteMicrosoftSsoStore(connections);
            var authenticationStore = new SqliteAuthenticationStore(connections);
            var authentication = new AuthenticationService(
                authenticationStore,
                new BCryptPasswordVerifier(),
                new BCryptPasswordHasher(),
                new SiteTypeQueries(new StubSiteTypeDirectory([])));
            var service = new MicrosoftSsoService(
                store, authenticationStore, new BCryptPasswordVerifier(), authentication);

            var first = await service.BeginSignInAsync(TenantId, ObjectId, CancellationToken.None);
            Assert.True(first.RequiresLink);
            Assert.Equal(43, first.Code.Length);
            Assert.Equal(43, first.BrowserBinding.Length);
            Assert.Equal(1L, await ScalarAsync(connections, "SELECT count(*) FROM users"));

            Assert.Null(await service.LinkAsync(
                first.Code, CapabilityTokenHash.CreateToken(), "alice", Password, CancellationToken.None));
            Assert.Equal(0L, await ScalarAsync(connections,
                $"SELECT failed_link_attempts FROM microsoft_sso_flows WHERE code_hash = '{CapabilityTokenHash.Sha256(first.Code)}'"));
            Assert.Null(await service.LinkAsync(first.Code, first.BrowserBinding, "alice", "wrong password", CancellationToken.None));
            var linked = await service.LinkAsync(first.Code, first.BrowserBinding, "alice", Password, CancellationToken.None);
            Assert.NotNull(linked);
            Assert.Equal("alice", linked.User.Username);
            Assert.Equal(1L, await ScalarAsync(connections, "SELECT count(*) FROM microsoft_sso_identities"));
            Assert.Equal(1L, await ScalarAsync(connections,
                "SELECT count(*) FROM account_audit_events WHERE event_type = 'microsoft_sso_linked'"));
            Assert.Equal(1L, await ScalarAsync(connections, "SELECT count(*) FROM user_sessions"));
            Assert.Equal(64L, await ScalarAsync(connections,
                $"SELECT length(code_hash) FROM microsoft_sso_flows WHERE code_hash = '{CapabilityTokenHash.Sha256(first.Code)}'"));
            Assert.Equal(64L, await ScalarAsync(connections,
                $"SELECT length(binding_hash) FROM microsoft_sso_flows WHERE code_hash = '{CapabilityTokenHash.Sha256(first.Code)}'"));
            Assert.Null(await ScalarValueAsync(connections,
                "SELECT code_hash FROM microsoft_sso_flows WHERE code_hash = $code",
                ("$code", first.Code)));
            Assert.Null(await ScalarValueAsync(connections,
                "SELECT binding_hash FROM microsoft_sso_flows WHERE binding_hash = $binding",
                ("$binding", first.BrowserBinding)));
            Assert.Null(await service.LinkAsync(first.Code, first.BrowserBinding, "alice", Password, CancellationToken.None));

            var secondIdentity = await service.BeginSignInAsync(TenantId, OtherObjectId, CancellationToken.None);
            Assert.True(secondIdentity.RequiresLink);
            for (var attempt = 0; attempt < MicrosoftSsoService.MaximumLinkAttempts; attempt++)
            {
                Assert.Null(await service.LinkAsync(
                    secondIdentity.Code, secondIdentity.BrowserBinding, "alice", "wrong password", CancellationToken.None));
            }
            Assert.Null(await service.LinkAsync(
                secondIdentity.Code, secondIdentity.BrowserBinding, "alice", Password, CancellationToken.None));
            Assert.Equal(1L, await ScalarAsync(connections, "SELECT count(*) FROM microsoft_sso_identities"));
            Assert.Equal(1L, await ScalarAsync(connections, "SELECT count(*) FROM user_sessions"));

            var linkedIdentity = await service.BeginSignInAsync(TenantId, ObjectId, CancellationToken.None);
            Assert.False(linkedIdentity.RequiresLink);
            Assert.Null(await service.ExchangeAsync(
                linkedIdentity.Code, CapabilityTokenHash.CreateToken(), CancellationToken.None));
            var redemptions = await Task.WhenAll(Enumerable.Range(0, 6)
                .Select(_ => service.ExchangeAsync(
                    linkedIdentity.Code, linkedIdentity.BrowserBinding, CancellationToken.None)));
            Assert.Single(redemptions, result => result is not null);
            Assert.Null(await service.ExchangeAsync(
                linkedIdentity.Code, linkedIdentity.BrowserBinding, CancellationToken.None));
            Assert.Equal(2L, await ScalarAsync(connections, "SELECT count(*) FROM user_sessions"));

            var expiredCode = CapabilityTokenHash.CreateToken();
            var expiredBinding = CapabilityTokenHash.CreateToken();
            var now = DateTime.UtcNow;
            Assert.False(await store.CreateFlowAsync(
                CapabilityTokenHash.Sha256(expiredCode),
                CapabilityTokenHash.Sha256(expiredBinding),
                TenantId,
                ObjectId,
                now.AddMinutes(-6),
                now.AddMinutes(-1),
                CancellationToken.None));
            Assert.Null(await store.RedeemForSessionAsync(
                CapabilityTokenHash.Sha256(expiredCode),
                CapabilityTokenHash.Sha256(expiredBinding),
                CapabilityTokenHash.Sha256(CapabilityTokenHash.CreateToken()),
                now,
                CancellationToken.None));

            Assert.NotNull(await authentication.AuthenticateAsync("alice", Password, CancellationToken.None));
        }
        finally
        {
            Directory.Delete(workspace.FullName, true);
        }
    }

    private static async Task AddUserAsync(SqliteConnectionFactory connections)
    {
        await using var connection = connections.Create();
        await connection.OpenAsync();
        await using var insert = connection.CreateCommand();
        insert.CommandText = """
            INSERT INTO users (id, username, password_hash, account_type, is_active, created_at)
            VALUES (1, 'alice', $password_hash, 'individual', 1, '2026-12-30 00:00:00.000000')
            """;
        insert.Parameters.AddWithValue("$password_hash", PasswordHash);
        await insert.ExecuteNonQueryAsync();
    }

    private static async Task<long> ScalarAsync(SqliteConnectionFactory connections, string sql) =>
        Convert.ToInt64(await ScalarValueAsync(connections, sql));

    private static async Task<object?> ScalarValueAsync(
        SqliteConnectionFactory connections,
        string sql,
        params (string Name, object Value)[] parameters)
    {
        await using var connection = connections.Create();
        await connection.OpenAsync();
        await using var command = connection.CreateCommand();
        command.CommandText = sql;
        foreach (var (name, value) in parameters)
        {
            command.Parameters.AddWithValue(name, value);
        }

        return await command.ExecuteScalarAsync();
    }

    private sealed class StubSiteTypeDirectory(IReadOnlyList<string> siteTypes) : ISiteTypeDirectory
    {
        public Task<IReadOnlyList<string>> GetDatabaseSiteTypesAsync(CancellationToken cancellationToken) =>
            Task.FromResult(siteTypes);
    }
}
