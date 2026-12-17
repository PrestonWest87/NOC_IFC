using System.Text.Json;
using NocIfc.Application.Abstractions.Settings;
using NocIfc.Application.Features.Settings;
using Xunit;

namespace NocIfc.Application.Tests;

public sealed class FiberNetworkDatabaseSettingsCommandsTests
{
    private static readonly SqlServerConnectionInfo Connection = new(
        "sql01.example.internal",
        "10.20.30.40",
        "FIBER",
        null,
        null,
        "ifc_reader",
        true);

    [Fact]
    public async Task SavesReadOnlyConnectionWithoutReturningPasswordAndTestsUsingSavedSecret()
    {
        var store = new StubSettingsStore();
        var client = new StubSqlServerClient();
        var commands = new FiberNetworkDatabaseSettingsCommands(store, client);

        await commands.SaveConnectionAsync(
            new FiberNetworkDatabaseConnectionUpdate(Connection, "private-password", false),
            17,
            "settings-admin",
            CancellationToken.None);
        var view = await commands.GetAsync(CancellationToken.None);
        var test = await commands.TestConnectionAsync(CancellationToken.None);

        Assert.Equal(Connection, view.Connection);
        Assert.True(view.PasswordConfigured);
        Assert.DoesNotContain("private-password", JsonSerializer.Serialize(view), StringComparison.Ordinal);
        Assert.Equal(SqlServerMetadataStatus.Available, test.Status);
        Assert.Equal("private-password", client.PasswordUsed);
        Assert.Equal(17, store.ActorUserId);
        Assert.Contains("fiber_network_database_config_json", store.LastAuditFields);
        Assert.Contains("fiber_network_database_password", store.LastAuditFields);
    }

    [Fact]
    public async Task LegacyConnectionSettingsContinueToRequireTls()
    {
        var store = new StubSettingsStore
        {
            ConnectionJson = """{"serverName":"sql01.example.internal","ipAddress":"10.20.30.40","instanceName":"FIBER","tcpPort":null,"databaseName":null,"username":"ifc_reader"}""",
            Password = "private-password",
        };
        var client = new StubSqlServerClient();
        var commands = new FiberNetworkDatabaseSettingsCommands(store, client);

        await commands.TestConnectionAsync(CancellationToken.None);

        Assert.True(client.RequireTlsUsed);
    }

    [Fact]
    public async Task TopologyDiagnosticDoesNotQueryWithoutSavedCredentials()
    {
        var commands = new FiberNetworkDatabaseSettingsCommands(new StubSettingsStore(), new StubSqlServerClient());

        var result = await commands.DiagnoseTopologyAsync(CancellationToken.None);

        Assert.Equal(SqlServerTopologyDiagnosticStatus.CredentialsNotConfigured, result.Status);
        Assert.Empty(result.Examples);
    }

    [Fact]
    public async Task RejectsChangingSqlUsernameWithoutReplacingThePassword()
    {
        var store = new StubSettingsStore();
        var commands = new FiberNetworkDatabaseSettingsCommands(store, new StubSqlServerClient());
        await commands.SaveConnectionAsync(
            new FiberNetworkDatabaseConnectionUpdate(Connection, "private-password", false),
            17,
            "settings-admin",
            CancellationToken.None);

        await Assert.ThrowsAsync<ArgumentException>(() => commands.SaveConnectionAsync(
            new FiberNetworkDatabaseConnectionUpdate(Connection with { Username = "different_user" }, null, false),
            17,
            "settings-admin",
            CancellationToken.None));
    }

    [Theory]
    [InlineData("127.0.0.1")]
    [InlineData("169.254.10.20")]
    [InlineData("224.1.2.3")]
    public async Task RejectsLoopbackLinkLocalAndMulticastSqlTargets(string ipAddress)
    {
        var commands = new FiberNetworkDatabaseSettingsCommands(new StubSettingsStore(), new StubSqlServerClient());
        await Assert.ThrowsAsync<ArgumentException>(() => commands.SaveConnectionAsync(
            new FiberNetworkDatabaseConnectionUpdate(Connection with { IpAddress = ipAddress }, "password", false),
            17,
            "settings-admin",
            CancellationToken.None));
    }

    [Fact]
    public async Task AllowsInternalUnicastAddressForAnOperatorConfiguredSqlServer()
    {
        var store = new StubSettingsStore();
        var commands = new FiberNetworkDatabaseSettingsCommands(store, new StubSqlServerClient());

        await commands.SaveConnectionAsync(
            new FiberNetworkDatabaseConnectionUpdate(Connection, "password", false),
            17,
            "settings-admin",
            CancellationToken.None);

        Assert.NotNull((await commands.GetAsync(CancellationToken.None)).Connection);
    }

    [Fact]
    public async Task DiscoversColumnsForManuallyEnteredSchemaAndTableNames()
    {
        var store = new StubSettingsStore();
        var client = new StubSqlServerClient();
        var commands = new FiberNetworkDatabaseSettingsCommands(store, client);
        await commands.SaveConnectionAsync(
            new FiberNetworkDatabaseConnectionUpdate(Connection, "password", false),
            17,
            "settings-admin",
            CancellationToken.None);

        var result = await commands.DiscoverColumnsAsync("fiber", "Cable Spans", CancellationToken.None);

        Assert.Equal(SqlServerMetadataStatus.Available, result.Status);
        Assert.Equal("fiber", client.SchemaName);
        Assert.Equal("Cable Spans", client.TableName);
        Assert.Equal("password", client.PasswordUsed);
    }

    [Fact]
    public async Task DoesNotAttemptMetadataQueryWithoutSavedPassword()
    {
        var store = new StubSettingsStore();
        var client = new StubSqlServerClient();
        var commands = new FiberNetworkDatabaseSettingsCommands(store, client);
        await commands.SaveConnectionAsync(
            new FiberNetworkDatabaseConnectionUpdate(Connection, null, false),
            17,
            "settings-admin",
            CancellationToken.None);

        var result = await commands.DiscoverColumnsAsync("dbo", "FiberCable", CancellationToken.None);

        Assert.Equal(SqlServerMetadataStatus.CredentialsNotConfigured, result.Status);
        Assert.Equal(0, client.MetadataQueryCount);
    }

    [Fact]
    public async Task SavesPerTableRoleMappingsAndRejectsCableWithoutTopologyOrGeometry()
    {
        var store = new StubSettingsStore();
        var commands = new FiberNetworkDatabaseSettingsCommands(store, new StubSqlServerClient());
        var cable = new FiberNetworkTableDefinition(
            "cable",
            "Cable spans",
            "dbo",
            "FiberCable",
            "cable",
            """{"sourceWkid":26915,"geometryMode":"spatial","fields":{"featureId":"GlobalID","span":"Span_Number","section":"Section_ID","displayName":"facilityID","measuredLengthM":"Mileage","class":"class","status":"status","geometryColumn":"Shape"},"classValues":{"A":"AERIAL","B":"BURIED"},"measuredLengthUnit":"MILES","selectedFields":["cableType"]}""");
        var point = new FiberNetworkTableDefinition(
            "point",
            "Splice points",
            "dbo",
            "FiberPoint",
            "point",
            """{"sourceWkid":26915,"geometryMode":"coordinates","fields":{"featureId":"PointID","displayName":"Name","pointKind":"Subtype","latitudeColumn":"Latitude","longitudeColumn":"Longitude"},"pointKindValues":{"10":"SPLICE_POINT","20":"HANDHOLE"},"selectedFields":["District"]}""");

        await commands.SaveTablesAsync([cable, point], 17, "settings-admin", CancellationToken.None);
        var view = await commands.GetAsync(CancellationToken.None);

        Assert.Equal(2, view.Tables.Count);
        Assert.Contains("\"section\":\"Section_ID\"", view.Tables[0].SchemaJson, StringComparison.Ordinal);
        Assert.Contains("\"span\":\"Span_Number\"", view.Tables[0].SchemaJson, StringComparison.Ordinal);
        Assert.Contains("\"class\":\"class\"", view.Tables[0].SchemaJson, StringComparison.Ordinal);
        Assert.Contains("\"A\":\"AERIAL\"", view.Tables[0].SchemaJson, StringComparison.Ordinal);
        Assert.Contains("\"measuredLengthM\":\"Mileage\"", view.Tables[0].SchemaJson, StringComparison.Ordinal);
        Assert.Contains("\"measuredLengthUnit\":\"MILES\"", view.Tables[0].SchemaJson, StringComparison.Ordinal);
        Assert.DoesNotContain("fromNodeId", view.Tables[0].SchemaJson, StringComparison.Ordinal);
        Assert.Contains("cableType", view.Tables[0].SchemaJson, StringComparison.Ordinal);
        Assert.Contains("latitudeColumn", view.Tables[1].SchemaJson, StringComparison.Ordinal);
        Assert.Equal(["fiber_network_database_tables_json"], store.LastAuditFields);

        var invalidCable = cable with
        {
            SchemaJson = """{"sourceWkid":26915,"geometryMode":"spatial","fields":{"featureId":"GlobalID","span":"SpanID","section":"SectionID","displayName":"Name","measuredLengthM":"LengthM","geometryColumn":"Shape"}}""",
        };
        var exception = await Assert.ThrowsAsync<ArgumentException>(() => commands.SaveTablesAsync(
            [invalidCable], 17, "settings-admin", CancellationToken.None));
        Assert.Contains("schemaJson.fields.class", exception.Message, StringComparison.Ordinal);

        var invalidClassValues = cable with
        {
            SchemaJson = """{"sourceWkid":26915,"geometryMode":"spatial","fields":{"featureId":"GlobalID","span":"Span_ID","section":"Section_ID","displayName":"facilityID","measuredLengthM":"meters","class":"class","status":"status","geometryColumn":"Shape"},"classValues":{}}""",
        };
        var classValuesException = await Assert.ThrowsAsync<ArgumentException>(() => commands.SaveTablesAsync(
            [invalidClassValues], 17, "settings-admin", CancellationToken.None));
        Assert.Contains("schemaJson.classValues", classValuesException.Message, StringComparison.Ordinal);

        var invalidLengthUnit = cable with
        {
            SchemaJson = """{"sourceWkid":26915,"geometryMode":"spatial","fields":{"featureId":"GlobalID","span":"Span_Number","section":"Section_ID","displayName":"facilityID","measuredLengthM":"Mileage","class":"class","status":"status","geometryColumn":"Shape"},"classValues":{"A":"AERIAL","B":"BURIED"},"measuredLengthUnit":"YARDS"}""",
        };
        var lengthUnitException = await Assert.ThrowsAsync<ArgumentException>(() => commands.SaveTablesAsync(
            [invalidLengthUnit], 17, "settings-admin", CancellationToken.None));
        Assert.Contains("schemaJson.measuredLengthUnit", lengthUnitException.Message, StringComparison.Ordinal);

        var missingStatus = cable with
        {
            SchemaJson = cable.SchemaJson.Replace(",\"status\":\"status\"", "", StringComparison.Ordinal),
        };
        var statusException = await Assert.ThrowsAsync<ArgumentException>(() => commands.SaveTablesAsync(
            [missingStatus], 17, "settings-admin", CancellationToken.None));
        Assert.Contains("schemaJson.fields.status", statusException.Message, StringComparison.Ordinal);
    }

    private sealed class StubSettingsStore : IFiberNetworkDatabaseSettingsStore
    {
        public string? ConnectionJson { get; set; }
        public string? TablesJson { get; private set; }
        public string? Password { get; set; }
        public int ActorUserId { get; private set; }
        public string[] LastAuditFields { get; private set; } = [];

        public Task<FiberNetworkDatabaseSettingsStorage> GetAsync(CancellationToken cancellationToken) =>
            Task.FromResult(new FiberNetworkDatabaseSettingsStorage(ConnectionJson, TablesJson, !string.IsNullOrEmpty(Password)));

        public Task<string?> GetPasswordForProviderAsync(CancellationToken cancellationToken) => Task.FromResult(Password);

        public Task SaveConnectionAsync(string connectionJson, string? password, bool clearPassword, string updatedBy, int actorUserId, CancellationToken cancellationToken)
        {
            ConnectionJson = connectionJson;
            if (clearPassword) Password = null;
            else if (password is not null) Password = password;
            ActorUserId = actorUserId;
            LastAuditFields = password is not null || clearPassword
                ? ["fiber_network_database_config_json", "fiber_network_database_password"]
                : ["fiber_network_database_config_json"];
            return Task.CompletedTask;
        }

        public Task SaveTablesAsync(string tablesJson, string updatedBy, int actorUserId, CancellationToken cancellationToken)
        {
            TablesJson = tablesJson;
            ActorUserId = actorUserId;
            LastAuditFields = ["fiber_network_database_tables_json"];
            return Task.CompletedTask;
        }
    }

    private sealed class StubSqlServerClient : ISqlServerReadOnlyMetadataClient
    {
        public string? PasswordUsed { get; private set; }
        public bool? RequireTlsUsed { get; private set; }
        public string? SchemaName { get; private set; }
        public string? TableName { get; private set; }
        public int MetadataQueryCount { get; private set; }

        public Task<SqlServerConnectionTestResult> TestConnectionAsync(
            SqlServerConnectionInfo connection,
            string password,
            CancellationToken cancellationToken)
        {
            PasswordUsed = password;
            RequireTlsUsed = connection.RequireTls;
            return Task.FromResult(new SqlServerConnectionTestResult(SqlServerMetadataStatus.Available));
        }

        public Task<SqlServerColumnDiscoveryResult> DiscoverColumnsAsync(
            SqlServerConnectionInfo connection,
            string password,
            string schemaName,
            string tableName,
            CancellationToken cancellationToken)
        {
            PasswordUsed = password;
            SchemaName = schemaName;
            TableName = tableName;
            MetadataQueryCount++;
            return Task.FromResult(new SqlServerColumnDiscoveryResult(
                SqlServerMetadataStatus.Available,
                [new SqlServerColumnMetadata("GlobalID", "uniqueidentifier", false, 1, null, null, null)]));
        }
    }
}
