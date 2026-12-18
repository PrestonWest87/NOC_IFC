using System.Text.Json;
using Microsoft.Data.SqlClient;
using NocIfc.Application.Abstractions.FiberIncidents;
using NocIfc.Application.Abstractions.Settings;
using NocIfc.Application.Features.Settings;
using NocIfc.FiberGateway.SqlServer;
using Xunit;

namespace NocIfc.Application.Tests;

// Runs the real provider against the disposable SQL Server from qa/fiber-sql-fixture/up.sh.
// Opt-in: set FIBER_SQL_FIXTURE=1. Without it every test returns immediately.
// shortcut: xunit 2 has no runtime skip, so unconfigured runs pass vacuously; switch to Assert.Skip on xunit 3.
[Trait("Category", "LiveSqlServer")]
public sealed class SqlServerFiberNetworkLiveTests
{
    private const string PointMapping = """
        {"sourceWkid":26915,"geometryMode":"spatial",
         "fields":{"featureId":"GlobalID","displayName":"stationID","pointKind":"Subtype","geometryColumn":"Shape"},
         "pointKindValues":{"1":"SPLICE_POINT","6":"HANDHOLE"}}
        """;
    private const string CableMapping = """
        {"sourceWkid":26915,"geometryMode":"spatial",
         "fields":{"featureId":"GlobalID","span":"Span_Number","section":"Section_ID","displayName":"facilityID",
                   "measuredLengthM":"Mileage","class":"class","status":"status","enabled":"Enabled","geometryColumn":"Shape"},
         "classValues":{"CO":"AERIAL","CFO":"AERIAL","BFO":"BURIED"},"measuredLengthUnit":"MILES"}
        """;

    private static readonly Fixture? Live = Fixture.Load();

    [Fact]
    public async Task TracesLinearTrunkThroughHandholeAndBackwardsCable()
    {
        if (Live is null) return;
        var route = await Trace("A-100", "A-104");

        Assert.Equal(FiberNetworkFailure.None, route.Failure);
        Assert.Equal(["TA-001", "TA-002", "TA-003", "TA-004"], route.Value!.Spans.Select(span => span.Name));
        Assert.Equal(["A-100", "A-101", "HH-102", "A-103", "A-104"], route.Value.Points.Select(point => point.Name));
        Assert.Equal("HANDHOLE", route.Value.Points[2].Kind);
        Assert.InRange(route.Value.TotalMeasuredLengthM!.Value, 4_000, 4_200);
        // TA-003 is digitized 563000 -> 562000; the stored geometry must be turned to travel direction.
        var reversed = JsonDocument.Parse(route.Value.Spans[2].GeometryGeoJson).RootElement.GetProperty("coordinates");
        Assert.True(reversed[0][0].GetDouble() < reversed[reversed.GetArrayLength() - 1][0].GetDouble());
    }

    [Fact]
    public async Task TracesSpurOffRingButRejectsOppositeCornersOfASquareRing()
    {
        if (Live is null) return;
        var spur = await Trace("R-6", "R-3");
        Assert.Equal(FiberNetworkFailure.None, spur.Failure);
        Assert.Equal(["RR-006", "RR-005"], spur.Value!.Spans.Select(span => span.Name));

        // Both ways round the square are the same length.
        Assert.Equal("fiber_route_multiple_paths", (await Trace("R-1", "R-3")).ErrorCode);
        Assert.Equal("fiber_route_multiple_paths", (await Trace("R-6", "R-1")).ErrorCode);
        Assert.Equal(["RR-001"], (await Trace("R-1", "R-2")).Value!.Spans.Select(span => span.Name));
    }

    [Fact]
    public async Task TakesTheShortSideOfTheStatewideRing()
    {
        if (Live is null) return;
        // Conway-Alma-Springdale ring: 18 cables along I-40 versus ~270 the other way round.
        var route = await Trace("I40W-0048", "I40W-0030");
        Assert.Equal(FiberNetworkFailure.None, route.Failure);
        Assert.Equal(18, route.Value!.Spans.Count);
    }

    [Fact]
    public async Task SplitsMultiPartCableAndDropsTotalWhenALengthIsMissing()
    {
        if (Live is null) return;
        var route = await Trace("B-1", "B-3");

        Assert.Equal(FiberNetworkFailure.None, route.Failure);
        Assert.Equal(3, route.Value!.Spans.Count);
        Assert.EndsWith(":part:1", route.Value.Spans[0].Id, StringComparison.Ordinal);
        Assert.Null(route.Value.TotalMeasuredLengthM);
    }

    [Fact]
    public async Task ResolvesDuplicateStationIdsOnlyByGlobalId()
    {
        if (Live is null) return;
        Assert.Equal("fiber_route_start_station_id_ambiguous", (await Trace("DUP-1", "D-2")).ErrorCode);

        var globalId = await Live.ScalarAsync(
            "SELECT CONVERT(nvarchar(36), GlobalID) FROM dbo.sdm_SplicePoint WHERE stationID = 'DUP-1' AND Shape.STX = 575000");
        Assert.Equal(FiberNetworkFailure.None, (await Trace(globalId, "D-2")).Failure);
    }

    [Fact]
    public async Task RejectsProposedOnlyAndUnknownEndpoints()
    {
        if (Live is null) return;
        Assert.Equal("fiber_route_end_unattached", (await Trace("A-104", "P-300")).ErrorCode);
        Assert.Equal("fiber_route_start_station_id_not_found", (await Trace("NOPE-1", "A-104")).ErrorCode);
    }

    [Fact]
    public async Task TracesStatewideAcrossTheLittleRockJunction()
    {
        if (Live is null) return;
        const string last = "SELECT TOP (1) stationID FROM dbo.sdm_SplicePoint WHERE stationID LIKE '{0}' ORDER BY stationID DESC";
        var texarkana = await Live.ScalarAsync(string.Format(last, "JX-I30-%"));
        var westMemphis = await Live.ScalarAsync(string.Format(last, "JX-I40E-%"));

        var route = await Trace(texarkana, westMemphis);

        Assert.Equal(FiberNetworkFailure.None, route.Failure);
        Assert.InRange(route.Value!.Spans.Count, 200, 400);
        Assert.InRange(route.Value.TotalMeasuredLengthM!.Value / 1609.344, 250, 400); // miles
    }

    [Fact]
    public async Task RoutesFromCentralOfficeOnlyWhenItsSubtypeIsMapped()
    {
        if (Live is null) return;
        Assert.Equal("fiber_route_start_station_id_not_found", (await Trace("CO-LR", "A-104")).ErrorCode);

        var withCentralOffices = Live.WithMappings(PointMapping.Replace("\"6\":\"HANDHOLE\"", "\"6\":\"HANDHOLE\",\"2\":\"SPLICE_POINT\""), CableMapping);
        var route = await withCentralOffices.TraceRouteAsync(new FiberRouteQuery("CO-LR", "A-104"), CancellationToken.None);
        Assert.Equal(FiberNetworkFailure.None, route.Failure);
        Assert.Equal("TA-000", route.Value!.Spans[0].Name);
    }

    // The next one pins today's behavior on a case the production data may contain; change it when the rule changes.

    [Fact]
    public async Task CurrentlyRequiresSplicesExactlyOnCableEnds()
    {
        if (Live is null) return;
        Assert.Equal("fiber_route_start_unattached", (await Trace("M-150", "A-104")).ErrorCode); // on a vertex
        Assert.Equal("fiber_route_start_unattached", (await Trace("N-160", "A-101")).ErrorCode); // 1 cm off
    }

    [Fact]
    public async Task SkipsDisabledCablesWhenEnabledIsMapped()
    {
        if (Live is null) return;
        // TE-002 has Enabled = 0 and is shorter than the live TE-001.
        Assert.Equal(["TE-001"], (await Trace("E-1", "E-2")).Value!.Spans.Select(span => span.Name));

        var withoutEnabled = Live.WithMappings(PointMapping, CableMapping.Replace(",\"enabled\":\"Enabled\"", ""));
        var route = await withoutEnabled.TraceRouteAsync(new FiberRouteQuery("E-1", "E-2"), CancellationToken.None);
        Assert.Equal(["TE-002"], route.Value!.Spans.Select(span => span.Name));
    }

    [Fact]
    public async Task MapLayerMarksDisabledAndProposedCablesOutOfService()
    {
        if (Live is null) return;
        var layer = await Live.Provider.GetLayerAsync(new FiberNetworkBounds(-92.40, 34.70, -92.20, 35.05), CancellationToken.None);
        var inService = JsonDocument.Parse(layer.Value!.GeoJson).RootElement.GetProperty("features").EnumerateArray()
            .Select(feature => feature.GetProperty("properties"))
            .Where(properties => properties.TryGetProperty("inService", out _))
            .ToDictionary(properties => properties.GetProperty("name").GetString()!, properties => properties.GetProperty("inService").GetBoolean());
        Assert.True(inService["TA-001"]);
        Assert.False(inService["TA-P01"]); // proposed
        Assert.False(inService["TE-002"]); // disabled
    }

    [Fact]
    public async Task ServesMapLayerForViewport()
    {
        if (Live is null) return;
        var layer = await Live.Provider.GetLayerAsync(new FiberNetworkBounds(-92.40, 34.70, -92.20, 34.80), CancellationToken.None);

        Assert.Equal(FiberNetworkFailure.None, layer.Failure);
        var features = JsonDocument.Parse(layer.Value!.GeoJson).RootElement.GetProperty("features").EnumerateArray().ToArray();
        var names = features.Select(feature => feature.GetProperty("properties").GetProperty("name").GetString()).ToHashSet();
        Assert.Contains("A-100", names);
        Assert.Contains("TA-P01", names); // proposed cables are drawn
        Assert.DoesNotContain("CO-LR", names); // subtype 2 is not mapped
    }

    [Fact]
    public async Task LocalTraceIgnoresBulkCablesElsewhere()
    {
        if (Live is null) return;
        var cables = int.Parse(await Live.ScalarAsync("SELECT CONVERT(nvarchar(20), count(*)) FROM dbo.sdm_Cable WHERE status = 101"));
        if (cables <= SqlServerFiberNetworkProvider.MaximumRouteCableRows) return;
        // Only cables around the endpoints are read, so 21,000 far-off cables do not hit the cap.
        Assert.Equal(FiberNetworkFailure.None, (await Trace("A-100", "A-104")).Failure);
    }

    [Fact]
    public async Task ReaderLoginCannotWrite()
    {
        if (Live is null) return;
        var error = await Assert.ThrowsAsync<SqlException>(() =>
            Live.ScalarAsync("UPDATE dbo.sdm_Cable SET status = 11 WHERE 1 = 0; SELECT 'x'"));
        Assert.Equal(229, error.Number); // permission denied
    }

    [Fact]
    public async Task TracesThroughTheGatewayService()
    {
        if (Live is null) return;
        // The deployed path: API client -> HTTP -> gateway host -> SQL Server.
        await using var gateway = NocIfc.FiberGateway.FiberGatewayApp.Create(["--urls=http://127.0.0.1:0", "--FIBER_GATEWAY_TOKEN=live"]);
        await gateway.StartAsync();
        var client = new NocIfc.Infrastructure.Integrations.FiberIncidents.FiberGatewayClient(new HttpClient(),
            new(new Uri(gateway.Urls.Single()), "live"), Live.Settings);

        var route = await client.TraceRouteAsync(new FiberRouteQuery("I40W-0048", "I40W-0030"), CancellationToken.None);
        Assert.Equal(FiberNetworkFailure.None, route.Failure);
        Assert.Equal(18, route.Value!.Spans.Count);
    }

    private static Task<FiberNetworkResult<FiberNetworkRoute>> Trace(string start, string end) =>
        Live!.Provider.TraceRouteAsync(new FiberRouteQuery(start, end), CancellationToken.None);

    private sealed class Fixture(SqlServerConnectionInfo connection, string password)
    {
        public IFiberNetworkDatabaseSettingsStore Settings { get; } = new Store(connection, password, PointMapping, CableMapping);

        public SqlServerFiberNetworkProvider Provider => new(Settings);

        public SqlServerFiberNetworkProvider WithMappings(string pointMapping, string cableMapping) =>
            new(new Store(connection, password, pointMapping, cableMapping));

        public static Fixture? Load()
        {
            if (Environment.GetEnvironmentVariable("FIBER_SQL_FIXTURE") != "1") return null;
            var directory = new DirectoryInfo(AppContext.BaseDirectory);
            while (directory is not null && !File.Exists(Path.Combine(directory.FullName, "NocIfc.sln"))) directory = directory.Parent;
            var env = File.ReadAllLines(Path.Combine(directory!.FullName, "qa", "fiber-sql-fixture", ".env"))
                .Select(line => line.Split('=', 2)).Where(parts => parts.Length == 2).ToDictionary(parts => parts[0], parts => parts[1]);
            return new Fixture(
                new SqlServerConnectionInfo("localhost", "127.0.0.1", "MSSQLSERVER", int.Parse(env["FIBER_SQL_PORT"]),
                    "CrescentLinkTest", "ifc_reader", RequireTls: false),
                env["FIBER_SQL_READER_PASSWORD"]);
        }

        public async Task<string> ScalarAsync(string sql)
        {
            await using var db = new SqlConnection(SqlServerReadOnlyMetadataClient.CreateConnectionStringBuilder(connection, password).ConnectionString);
            await db.OpenAsync();
            await using var command = new SqlCommand(sql, db);
            return (string)(await command.ExecuteScalarAsync())!;
        }
    }

    private sealed class Store(SqlServerConnectionInfo connection, string password, string PointMapping, string CableMapping) : IFiberNetworkDatabaseSettingsStore
    {
        private readonly string tables = JsonSerializer.Serialize(new[]
        {
            new FiberNetworkTableDefinition("splices", "Splice points", "dbo", "sdm_SplicePoint", "point", PointMapping),
            new FiberNetworkTableDefinition("cables", "Cables", "dbo", "sdm_Cable", "cable", CableMapping),
        });

        public Task<FiberNetworkDatabaseSettingsStorage> GetAsync(CancellationToken cancellationToken) =>
            Task.FromResult(new FiberNetworkDatabaseSettingsStorage(JsonSerializer.Serialize(connection), tables, true));

        public Task<string?> GetPasswordForProviderAsync(CancellationToken cancellationToken) => Task.FromResult<string?>(password);

        public Task SaveConnectionAsync(string connectionJson, string? password, bool clearPassword, string updatedBy, int actorUserId, CancellationToken cancellationToken) =>
            throw new NotSupportedException();

        public Task SaveTablesAsync(string tablesJson, string updatedBy, int actorUserId, CancellationToken cancellationToken) =>
            throw new NotSupportedException();
    }
}
