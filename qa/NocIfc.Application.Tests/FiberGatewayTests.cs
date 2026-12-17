using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.Extensions.DependencyInjection;
using NocIfc.Application.Abstractions.FiberIncidents;
using NocIfc.Application.Abstractions.Settings;
using NocIfc.Application.Features.Settings;
using NocIfc.FiberGateway;
using NocIfc.Infrastructure.Integrations.FiberIncidents;
using Xunit;

namespace NocIfc.Application.Tests;

/// <summary>The real gateway host on a loopback port, with the SQL Server implementations replaced by fakes.</summary>
public sealed class FiberGatewayTests : IAsyncLifetime
{
    private const string Token = "test-gateway-token";
    private readonly FakeNetwork network = new();
    private readonly FakeSqlServer sqlServer = new();
    private WebApplication? gateway;
    private Uri baseUrl = null!;

    public async Task InitializeAsync()
    {
        gateway = FiberGatewayApp.Create(["--urls=http://127.0.0.1:0", $"--FIBER_GATEWAY_TOKEN={Token}"], services =>
        {
            services.AddSingleton<Func<IFiberNetworkDatabaseSettingsStore, IFiberNetworkProvider>>(store =>
            {
                network.Store = store;
                return network;
            });
            services.AddSingleton<ISqlServerReadOnlyMetadataClient>(sqlServer);
            services.AddSingleton<ISqlServerFiberTopologyDiagnosticClient>(sqlServer);
        });
        await gateway.StartAsync();
        baseUrl = new Uri(gateway.Urls.Single());
    }

    public async Task DisposeAsync()
    {
        if (gateway is not null) await gateway.DisposeAsync();
    }

    [Fact]
    public async Task RouteAndLayerRoundTripWithTheSavedSettings()
    {
        var client = Client(Token);

        var route = await client.TraceRouteAsync(new FiberRouteQuery("A-1", "A-2"), CancellationToken.None);
        Assert.Equal(JsonSerializer.Serialize(FakeNetwork.Route), JsonSerializer.Serialize(route.Value));
        // The gateway's provider saw exactly what the API has stored, password included.
        Assert.Equal("""{"serverName":"sql"}""", (await network.Store!.GetAsync(CancellationToken.None)).ConnectionJson);
        Assert.Equal("secret-password", await network.Store.GetPasswordForProviderAsync(CancellationToken.None));

        var layer = await client.GetLayerAsync(new FiberNetworkBounds(-94, 33, -90, 36), CancellationToken.None);
        Assert.Equal(FiberNetworkFailure.OverLimit, layer.Failure);
        Assert.Equal("fiber_layer_feature_limit_exceeded", layer.ErrorCode);
    }

    [Fact]
    public async Task MetadataAndDiagnosticsPassThrough()
    {
        var client = Client(Token);
        var connection = new SqlServerConnectionInfo("sql", "10.0.0.1", "", 1433, "Fiber", "reader");

        Assert.Equal(SqlServerMetadataStatus.AuthenticationFailed,
            (await client.TestConnectionAsync(connection, "pw", CancellationToken.None)).Status);
        var columns = await client.DiscoverColumnsAsync(connection, "pw", "dbo", "sdm_Cable", CancellationToken.None);
        Assert.Equal("Shape", Assert.Single(columns.Columns).Name);
        Assert.Equal(("pw", "dbo", "sdm_Cable"), sqlServer.LastColumnsRequest);
        var table = new FiberNetworkTableDefinition("t", "T", "dbo", "x", "point", "{}");
        Assert.Equal(7, (await client.DiagnoseAsync(connection, "pw", table, table, CancellationToken.None)).CableRowsChecked);
    }

    [Fact]
    public async Task GatewayProblemsReadAsUnavailableNotAsSqlServerAnswers()
    {
        var connection = new SqlServerConnectionInfo("sql", "10.0.0.1", "", 1433, "Fiber", "reader");
        var query = new FiberRouteQuery("A-1", "A-2");

        var wrongToken = Client("not-the-token");
        Assert.Equal("fiber_gateway_unauthorized", (await wrongToken.TraceRouteAsync(query, CancellationToken.None)).ErrorCode);
        Assert.Equal(SqlServerMetadataStatus.GatewayUnavailable,
            (await wrongToken.TestConnectionAsync(connection, "pw", CancellationToken.None)).Status);

        var unconfigured = new FiberGatewayClient(new HttpClient(), new FiberGatewayOptions(null, null), new Settings());
        Assert.Equal("fiber_gateway_not_configured", (await unconfigured.TraceRouteAsync(query, CancellationToken.None)).ErrorCode);

        var stopped = new FiberGatewayClient(new HttpClient(), new FiberGatewayOptions(new Uri("http://127.0.0.1:9"), Token), new Settings());
        var down = await stopped.TraceRouteAsync(query, CancellationToken.None);
        Assert.Equal((FiberNetworkFailure.Unavailable, "fiber_gateway_unavailable"), (down.Failure, down.ErrorCode));
    }

    private FiberGatewayClient Client(string token) => new(new HttpClient(), new FiberGatewayOptions(baseUrl, token), new Settings());

    private sealed class Settings : IFiberNetworkDatabaseSettingsStore
    {
        public Task<FiberNetworkDatabaseSettingsStorage> GetAsync(CancellationToken cancellationToken) =>
            Task.FromResult(new FiberNetworkDatabaseSettingsStorage("""{"serverName":"sql"}""", "[]", true));

        public Task<string?> GetPasswordForProviderAsync(CancellationToken cancellationToken) => Task.FromResult<string?>("secret-password");

        public Task SaveConnectionAsync(string connectionJson, string? password, bool clearPassword, string updatedBy, int actorUserId, CancellationToken cancellationToken) =>
            throw new NotSupportedException();

        public Task SaveTablesAsync(string tablesJson, string updatedBy, int actorUserId, CancellationToken cancellationToken) =>
            throw new NotSupportedException();
    }

    private sealed class FakeNetwork : IFiberNetworkProvider
    {
        public static readonly FiberNetworkRoute Route = new("A-1", "A-2", new DateTime(2026, 12, 17, 0, 0, 0, DateTimeKind.Utc),
            "cables", "Cables", "sqlserver:cables:rev", 1609.3,
            [new FiberNetworkSpan("C-1", "Span 1", 1, "A-1", "A-2", """{"type":"LineString","coordinates":[[-92,34],[-92.01,34]]}""", 1609.3)],
            [
                new FiberNetworkPoint("G-1", "SPLICE_POINT", "A-1", 0, "C-1", """{"type":"Point","coordinates":[-92,34]}"""),
                new FiberNetworkPoint("G-2", "HANDHOLE", "A-2", 1, "C-1", """{"type":"Point","coordinates":[-92.01,34]}"""),
            ]);

        public IFiberNetworkDatabaseSettingsStore? Store { get; set; }

        public Task<FiberNetworkResult<FiberNetworkRoute>> TraceRouteAsync(FiberRouteQuery query, CancellationToken cancellationToken) =>
            Task.FromResult(FiberNetworkResult<FiberNetworkRoute>.Success(Route));

        public Task<FiberNetworkResult<FiberNetworkLayer>> GetLayerAsync(FiberNetworkBounds bounds, CancellationToken cancellationToken) =>
            Task.FromResult(FiberNetworkResult<FiberNetworkLayer>.Failed(FiberNetworkFailure.OverLimit, "fiber_layer_feature_limit_exceeded"));

        public IReadOnlyList<FiberNetworkLinkStatus> GetLinkStatuses() => [];
    }

    private sealed class FakeSqlServer : ISqlServerReadOnlyMetadataClient, ISqlServerFiberTopologyDiagnosticClient
    {
        public (string, string, string) LastColumnsRequest { get; private set; }

        public Task<SqlServerConnectionTestResult> TestConnectionAsync(SqlServerConnectionInfo connection, string password, CancellationToken cancellationToken) =>
            Task.FromResult(new SqlServerConnectionTestResult(SqlServerMetadataStatus.AuthenticationFailed, 18456));

        public Task<SqlServerColumnDiscoveryResult> DiscoverColumnsAsync(SqlServerConnectionInfo connection, string password, string schemaName, string tableName, CancellationToken cancellationToken)
        {
            LastColumnsRequest = (password, schemaName, tableName);
            return Task.FromResult(new SqlServerColumnDiscoveryResult(SqlServerMetadataStatus.Available,
                [new SqlServerColumnMetadata("Shape", "geometry", true, 1, null, null, null)]));
        }

        public Task<SqlServerTopologyDiagnosticResult> DiagnoseAsync(SqlServerConnectionInfo connection, string password, FiberNetworkTableDefinition pointTable, FiberNetworkTableDefinition cableTable, CancellationToken cancellationToken) =>
            Task.FromResult(new SqlServerTopologyDiagnosticResult(SqlServerTopologyDiagnosticStatus.Available, 7, 0, 0, 0, 0, 0, false, []));
    }
}
