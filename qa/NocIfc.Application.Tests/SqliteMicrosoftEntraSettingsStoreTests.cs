using NocIfc.Application.Features.Identity;
using NocIfc.Infrastructure.Persistence.EntityFramework;
using NocIfc.Infrastructure.Persistence.Sqlite;
using Xunit;

namespace NocIfc.Application.Tests;

public sealed class SqliteMicrosoftEntraSettingsStoreTests
{
    [Fact]
    public async Task AdminConfigurationPersistsAndCanReturnToEnvironmentFallback()
    {
        var workspace = Directory.CreateTempSubdirectory("nocifc-microsoft-settings-");
        try
        {
            var databasePath = Path.Combine(workspace.FullName, "database.sqlite");
            using (File.Create(databasePath)) { }
            DatabaseMigrator.Migrate(databasePath);
            var store = new SqliteMicrosoftEntraSettingsStore(
                new SqliteConnectionFactory($"sqlite:///{databasePath}"));
            var settings = MicrosoftEntraConfiguration.Create(
                true,
                "11111111-1111-4111-8111-111111111111",
                "33333333-3333-4333-8333-333333333333",
                "test-client-secret",
                "https://ifc.example.com/api/v1/auth/microsoft/callback");

            Assert.Null(await store.GetAsync(CancellationToken.None));
            await store.SaveAsync(settings, CancellationToken.None);

            var loaded = await store.GetAsync(CancellationToken.None);
            Assert.Equal(settings, loaded);

            await store.ResetAsync(CancellationToken.None);
            Assert.Null(await store.GetAsync(CancellationToken.None));
        }
        finally
        {
            Directory.Delete(workspace.FullName, true);
        }
    }
}
